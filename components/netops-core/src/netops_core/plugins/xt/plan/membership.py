from __future__ import annotations

import hashlib
import json
import re

from netops_core.api import ANSWER_UNREADABLE, Rejected

from ..audit import management_exos as _management_exos

DEFAULT_VLAN = "Default"
EXPLICIT_DEFAULT = ("configure", "vlan", "default", "delete", "ports", "all")
DEFAULT_ROUTER = ("configure", "vr", "vr-default")
LAG_MEMBER_REFUSAL = ("VLAN membership of a link aggregation changes only through its master port; the other ports"
                      " follow the master")
NATIVE_REFUSAL = ("the port must have exactly one known native VLAN, or tagged VLANs only, before and after the"
                  " change")
# show ports N vlan prints a port without a native VLAN as "Untagged  None" (measured on 33.7.1.6-patch1-11)
NO_NATIVE = "None"


def _explicit_default(command) -> bool:
    return not command.upm_profile and tuple(token.casefold() for token in command.tokens) == EXPLICIT_DEFAULT


def default_rendering(snapshot, command) -> bool:
    if snapshot.inventory is None or command.upm_profile:
        return False
    if _explicit_default(command):
        return True
    tokens = tuple(token.casefold() for token in command.tokens)
    if len(tokens) != 6 or tokens[:3] != DEFAULT_ROUTER or tokens[3] not in ("add", "delete") or tokens[4] != "ports":
        return False
    try:
        return _management_exos.ports(command.tokens[5]) == snapshot.inventory
    except (ValueError, IndexError):
        return False


def _implicit(snapshot) -> bool:
    return snapshot.inventory is not None and not any(_explicit_default(command) for command in snapshot.commands)


def _expanded(snapshot):
    try:
        return _management_exos.exos_model(snapshot.configuration,
                                           _management_exos.port_inventory(snapshot.configuration))
    except ValueError:
        raise Rejected(["VLAN membership cannot be evaluated from this snapshot"],
                       reason_codes=[ANSWER_UNREADABLE]) from None


def implicit_default(snapshot) -> set:
    if not _implicit(snapshot):
        return set()
    _vlans, members, _descriptions = _expanded(snapshot)
    return {port for port in snapshot.inventory if not members.get(port, {}).get("untagged")}


def model(snapshot):
    vlans, members, descriptions = _expanded(snapshot)
    if _implicit(snapshot):
        vlans.setdefault(DEFAULT_VLAN, {})
        for port in snapshot.inventory:
            modes = members.setdefault(port, {"tagged": set(), "untagged": set()})
            if not modes["untagged"]:
                modes["untagged"].add(DEFAULT_VLAN)
    return vlans, members, descriptions


def states(snapshot):
    _vlans, members, _descriptions = model(snapshot)
    result = {}
    for port, modes in members.items():
        # a tagged-only trunk has no native VLAN; a port without any VLAN is not managed here
        if len(modes["untagged"]) > 1 or not (modes["untagged"] or modes["tagged"]):
            continue
        result[port] = {"tagged": " ".join(sorted(modes["tagged"]))}
        if modes["untagged"]:
            result[port]["untagged"] = next(iter(modes["untagged"]))
    return result


def lag_groups(snapshot) -> list[set]:
    affected = []
    for command in snapshot.commands:
        t = command.tokens
        if t[:2] == ("enable", "sharing"):
            try:
                group = t.index("grouping") if "grouping" in t else t.index("group")
                affected.append(_management_exos.ports(t[2], snapshot.inventory)
                                | _management_exos.ports(t[group + 1], snapshot.inventory))
            except (ValueError, IndexError):
                raise Rejected(["link aggregation cannot be evaluated"], reason_codes=[ANSWER_UNREADABLE]) from None
    return affected


def lag_ports(snapshot) -> set:
    return set().union(*lag_groups(snapshot))


def lag_masters(snapshot) -> dict:
    """Master port of every link aggregation and the ports of its group (the master included)."""
    masters = {}
    for command in snapshot.commands:
        t = command.tokens
        if t[:2] == ("enable", "sharing") and len(t) >= 3:
            group = next((members for members in lag_groups(snapshot) if t[2] in members), None)
            if group is not None:
                masters[t[2]] = group
    return masters


def prechecks(snapshot, key, before, after):
    vlans, members, _descriptions = model(snapshot)
    tagged = after.get("tagged", "").split()
    if (key not in members or len(members[key]["untagged"]) > 1
            or not (members[key]["untagged"] or members[key]["tagged"]) or not (after.get("untagged") or tagged)):
        return [NATIVE_REFUSAL]
    named = set(tagged) | ({after["untagged"]} if after.get("untagged") else set())
    if named - set(vlans):
        return ["a requested VLAN does not exist"]
    if after.get("untagged") in tagged:
        return ["the native VLAN cannot also be tagged on this port"]
    if not (before.get("untagged") and after.get("untagged")) and any(
            name.casefold() == NO_NATIVE.casefold() for name in vlans):
        return ["a VLAN named None makes a port without a native VLAN unreadable"]
    try:
        # the switch keeps the VLANs of a LAG on its master port; a member port refuses changes of its own
        if key in lag_ports(snapshot) and key not in lag_masters(snapshot):
            return [LAG_MEMBER_REFUSAL]
    except Rejected as exc:
        return list(exc.reasons)
    for command in snapshot.commands:
        t = command.tokens
        if (t == ("configure", "vlan", "untagged-ports", "auto-move", "off") and before.get("untagged")
                and after.get("untagged") and before["untagged"] != after["untagged"]):
            return ["native VLAN movement is disabled on this switch"]
    return []


def render(port, before, after):
    """Commands from one membership state to another. New VLANs are added before old ones leave, so a trunk whose
    VLANs are all replaced keeps a VLAN at every step (only a VLAN that changes its mode leaves before it returns)."""
    old_tagged, new_tagged = set(before.get("tagged", "").split()), set(after.get("tagged", "").split())
    old_native, new_native = before.get("untagged"), after.get("untagged")
    added = sorted(new_tagged - old_tagged)
    result = ["configure vlan %s add ports %s tagged" % (name, port) for name in added if name != old_native]
    if old_native != new_native and new_native is None:
        # a tagged-only trunk: the native VLAN leaves the port (a tagged member again below if requested)
        result.append("configure vlan %s delete ports %s" % (old_native, port))
    elif old_native != new_native:
        if new_native in old_tagged:
            result.append("configure vlan %s delete ports %s" % (new_native, port))
        result.append("configure vlan %s add ports %s untagged" % (new_native, port))
    result.extend("configure vlan %s add ports %s tagged" % (name, port) for name in added if name == old_native)
    result.extend("configure vlan %s delete ports %s" % (name, port) for name in sorted(old_tagged - new_tagged)
                  if name != new_native)
    return result


def rest_digest(snapshot, port, commands=None):
    vlans, members, descriptions = model(snapshot)
    other = {key: {mode: sorted(names) for mode, names in modes.items()}
             for key, modes in members.items() if key != port}
    lines = [command.text for command in (snapshot.commands if commands is None else commands)
             if (command.tokens[:2] != ("configure", "vlan") or command.tokens[3:5] != ("add", "ports"))
             and not default_rendering(snapshot, command)]
    body = {"other_memberships": other, "configuration": lines}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def prediction(snapshot, port, state):
    _vlans, members, _descriptions = model(snapshot)
    members[port] = {"tagged": set(state.get("tagged", "").split()),
                     "untagged": {state["untagged"]} if state.get("untagged") else set()}
    kept = [command for command in snapshot.commands
            if command.tokens[:2] != ("configure", "vlan") or command.tokens[3:5] != ("add", "ports")]
    added = []
    for key, modes in sorted(members.items()):
        for mode, names in sorted(modes.items()):
            added += ["configure vlan %s add ports %s %s" % (name, key, mode) for name in sorted(names)]
    return "\n".join(modular(snapshot, kept, added)) + "\n"


def modular(snapshot, commands, added, module="vlan"):
    modules = list(snapshot.configuration.modules)
    lines = [command.text for command in commands if command.module not in modules]
    target = module
    for module in modules:
        lines += ["# Module %s configuration." % module] + [command.text for command in commands if command.module == module]
        if module == target:
            lines += added
    if target not in modules and added:
        lines += ["# Module %s configuration." % target] + added
    return lines


PORT_NUMBER = re.compile(r"[1-9][0-9]*(?::[1-9][0-9]*)?")
MODE_ROW = re.compile(r"\s+(Untagged|Tagged)\s+(.*)")
PORT_ROW = re.compile(r"\s*(\S+)\s+(Untagged|Tagged)\s+(.*)")
NAME_LINE = re.compile(r"(\S+)\s*")


def _line(line):
    row = MODE_ROW.fullmatch(line)
    if row:
        return None, row[1], row[2].rstrip()
    row = PORT_ROW.fullmatch(line)
    if row:
        return row[1], row[2], row[3].rstrip()
    row = NAME_LINE.fullmatch(line)
    if row and set(row[1]) != {"-"}:
        return row[1], None, None
    return None, None, None


def label(text):
    for line in text.splitlines():
        identity = _line(line)[0]
        if identity is not None:
            return None if PORT_NUMBER.fullmatch(identity) else identity
    return None


def _selected(identity, port, alias):
    if PORT_NUMBER.fullmatch(identity):
        if identity != port:
            raise Rejected(["the check account returned another port"], reason_codes=[ANSWER_UNREADABLE])
    elif alias is None or identity != alias:
        raise Rejected(["the check account membership answer names the port by another name than the"
                        " display string the switch reports for port %s" % port], reason_codes=[ANSWER_UNREADABLE])


def shown(text, port, alias=None):
    if "VLAN Name(s)" not in text or "Untagged" not in text:
        raise Rejected(["the check account membership answer is not recognised"], reason_codes=[ANSWER_UNREADABLE])
    modes = {"Tagged": set(), "Untagged": set()}
    current = None
    matched = False
    for line in text.splitlines():
        identity, mode, names = _line(line)
        if identity is not None:
            _selected(identity, port, alias)
            matched = True
        if mode is not None:
            if not matched:
                if not names.strip():
                    continue
                raise Rejected(["membership answer has no selected port"], reason_codes=[ANSWER_UNREADABLE])
            current = mode
            names = re.split(r"[,\s]+", names)
            if not all(re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", name) for name in names):
                raise Rejected(["unsupported VLAN name in membership answer"], reason_codes=[ANSWER_UNREADABLE])
            modes[current].update(names)
        elif identity is None and matched and line.strip():
            if not current or not re.fullmatch(r"\s+[A-Za-z][A-Za-z0-9_, -]*", line.rstrip()):
                raise Rejected(["unsupported membership continuation"], reason_codes=[ANSWER_UNREADABLE])
            modes[current].update(re.split(r"[,\s]+", line.strip()))
    if modes["Untagged"] == {NO_NATIVE}:
        modes["Untagged"] = set()
    if not matched or len(modes["Untagged"]) > 1 or not (modes["Untagged"] or modes["Tagged"]):
        raise Rejected(["the check account must report one native VLAN or tagged VLANs only"],
                       reason_codes=[ANSWER_UNREADABLE])
    state = {"tagged": " ".join(sorted(modes["Tagged"]))}
    if modes["Untagged"]:
        state["untagged"] = next(iter(modes["Untagged"]))
    return state
