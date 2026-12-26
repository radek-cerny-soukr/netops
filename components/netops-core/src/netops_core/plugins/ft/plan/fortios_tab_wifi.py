"""wireless-controller vap with WPA2 or WPA3 personal credentials from the vault.

A create (secret-create) is an unassigned VAP: no wtp-profile and no override of a wtp names it, so no access point
broadcasts it. FortiOS creates an interface of the same name (type vap-switch, the derived object). ``security``
and the credentials never change (an update refuses them). Undo verifies the identity of the created object by its
ciphertext; when a model or build does not return stable SAE ciphertext, undo refuses the changed object.
"""
from __future__ import annotations

import re

from . import fortios_ap, fortios_secrets
from netops_core.api import Rejected, SnapshotRejected, VALUE_INVALID
from .fortios_tables import TableHooks

VAP = "wireless-controller vap"
ORDER = ("ssid", "security", "pmf", "schedule")
DERIVED_TABLE = "system interface"
DERIVED_TYPE = "vap-switch"
SECRETS = {"wpa2-only-personal": ("passphrase",), "wpa3-sae": ("sae-password",),
           "wpa3-sae-transition": ("passphrase", "sae-password")}


def secret_names(state):
    security = (state or {}).get("security")
    return SECRETS.get(security, ()) if isinstance(security, str) else ()


def render(profile, op, key, assign, remove):
    if op == "create":
        required = {name + "-ref" for name in secret_names(assign)}
        supplied = assign.keys() & {"passphrase-ref", "sae-password-ref"}
        if supplied != required:
            raise Rejected(["security %s requires exactly these vault references: %s"
                            % (assign["security"], ", ".join(sorted(required)))],
                           reason_codes=[fortios_secrets.REF_UNUSABLE])
    return fortios_secrets.render(profile, op, key, assign, remove, ORDER)


def prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    if "sae-password" not in secret_names(after):
        return []
    allowed = ("enable",) if after["security"] == "wpa3-sae" else ("enable", "optional")
    if after.get("pmf") not in allowed:
        raise Rejected(["security %s requires pmf %s" % (after["security"], " or ".join(allowed))],
                       reason_codes=[VALUE_INVALID])
    return []

TABLES = {
    VAP: TableHooks(VAP, kind="object", changeset_step=False, secret_attrs=("passphrase", "sae-password"),
                    render=render, prechecks=prechecks, rest_permission="wifi"),
}

DERIVED = {VAP: (DERIVED_TABLE, DERIVED_TYPE)}
IN_USE_CODE = {VAP: "fortios_derived_object_in_use"}


WTP = "wireless-controller wtp"
WTP_PROFILE = "wireless-controller wtp-profile"
RADIOS = tuple(f"radio-{number}" for number in range(1, 5))
RADIO_FIELDS = tuple(f"{radio}-vaps" for radio in RADIOS)
WTP_FIELDS = ("admin", "name", "wtp-profile")


def _unreadable():
    return Rejected(["FortiOS returned incomplete or ambiguous FortiAP configuration"],
                    reason_codes=["state_unreadable"])


def ap_state(entry):
    if entry.path[0] == WTP:
        return {**{name: entry.value(name) for name in WTP_FIELDS if name in entry.attrs},
                "admin": entry.value("admin", "enable")}
    state = {}
    for radio, field in zip(RADIOS, RADIO_FIELDS):
        node = entry.section(radio)
        if node is None or "vaps" not in node.attrs:
            continue
        members = node.values("vaps")
        if (not members or len(members) != len({name.casefold() for name in members})
                or any(not re.fullmatch(fortios_ap.NAME, name) for name in members)):
            raise _unreadable()
        state[field] = " ".join(members)
    return state


def read_ap(text, plan):
    table, key = plan["table"], plan["key"]
    try:
        # Some FortiOS accounts prepend a response header.
        start = text.index("config " + table)
        from . import fortios

        root = fortios.parse_snapshot(text[start:])
        objects = root.section(table).entries
        if set(root.sub) != {table} or set(objects) != {key} or fortios._repetitions(text[start:]):
            raise _unreadable()
        return ap_state(objects[key])
    except (ValueError, AttributeError, SnapshotRejected):
        raise _unreadable() from None


def render_ap(profile, op, key, assign, remove):
    from . import fortios

    lines = ["config " + profile.table, "edit " + fortios._quoted(key)]
    if profile.table == WTP:
        # A newly authorized AP must receive its intended name and profile as part of the same edit.
        lines.extend("unset " + name for name in remove)
        for name in ("name", "wtp-profile", "admin"):
            if name in assign:
                value = assign[name] if name == "admin" else fortios._quoted(assign[name])
                lines.append(f"set {name} {value}")
    else:
        for radio, field in zip(RADIOS, RADIO_FIELDS):
            if field in assign or field in remove:
                lines.append("config " + radio)
                if field in assign:
                    lines.append("set vaps " + " ".join(fortios._quoted(name) for name in assign[field].split()))
                else:
                    lines.append("unset vaps")
                lines.append("end")
    return [*lines, "next", "end"]


def predict_radio(tree, plan):
    from ..identity import fortios as l1_fortios

    entry = tree.section(WTP_PROFILE).entries[plan["key"]]
    for radio, field in zip(RADIOS, RADIO_FIELDS):
        before, after = (plan["predicted"][side].get(field) for side in ("before", "after"))
        if before == after:
            continue
        node = entry.section(radio)
        if after is None:
            node.attrs.pop("vaps", None)
        else:
            node.attrs["vaps"] = l1_fortios.Attr(tuple(after.split()), 0)


def radio_change(before, after):
    fields = [field for field in RADIO_FIELDS if before.get(field) != after.get(field)]
    if len(fields) != 1:
        raise Rejected(["change one WTP profile radio per request"], reason_codes=["action_unsupported"])
    field = fields[0]
    old = before.get(field, "").split()
    new = after.get(field, "").split()
    difference = set(old) ^ set(new)
    if (len(new) != len({vap.casefold() for vap in new}) or len(difference) != 1
            or [vap for vap in old if vap not in difference] != [vap for vap in new if vap not in difference]):
        raise Rejected(["add or remove one VAP while preserving the order of the other VAPs"],
                       reason_codes=["action_unsupported"])
    vap = next(iter(difference))
    return RADIO_FIELDS.index(field) + 1, vap, vap in new


def _protected(protected, table, name):
    return name is not None and name.casefold() in {
        item.casefold() for label in (table, "interface") for item in (protected or {}).get(label, ())
    }


def radio_aps(snapshot, key, radio):
    entries = snapshot.entries(WTP)
    if entries is None or snapshot.root.section(WTP) is None:
        raise _unreadable()
    result = []
    for ap, entry in entries.items():
        if entry.value("wtp-profile") != key or entry.value("admin", "enable") != "enable":
            continue
        node = entry.section(f"radio-{radio}")
        if node is not None:
            if (node.value("override-vaps", "disable") == "enable" or node.value("mode", "ap") != "ap"
                    or (node.value("override-vap-status", "disable") == "enable"
                        and node.value("vap-status", "enable") == "disable")):
                continue
            if node.value("override-band", "disable") == "enable":
                raise Rejected(["a WTP band override prevents verifying the inherited radio assignment"],
                               reason_codes=["action_unsupported"])
        result.append(ap)
    return sorted(result)


def radio_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    if impact != key:
        raise Rejected(["endpoint_impact must name the affected WTP profile"],
                       reason_codes=["endpoint_impact_required"])
    radio, vap, _enabled = radio_change(before, after)
    entry = snapshot.entries(WTP_PROFILE)[key].section(f"radio-{radio}")
    if (entry is None or entry.value("vap-all") != "manual" or entry.value("mode", "ap") != "ap"
            or entry.value("vap-status", "enable") != "enable"):
        raise Rejected(["the radio must use an enabled, manual VAP list in AP mode"],
                       reason_codes=["action_unsupported"])
    if vap not in (snapshot.entries(VAP) or {}):
        raise Rejected(["the affected VAP must exist"], reason_codes=["action_unsupported"])
    if (_protected(protected, VAP, vap)
            or any(_protected(protected, WTP, ap) for ap in radio_aps(snapshot, key, radio))):
        raise Rejected(["the change would affect a protected VAP or access point"],
                       reason_codes=["clear_protected_target"])
    return []


def wtp_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    if before.get("admin") not in ("enable", "disable", "discovered"):
        raise _unreadable()
    if not undo and (after.get("admin") != "enable" or not after.get("name")):
        raise Rejected(["authorize the FortiAP with a nonempty name"], reason_codes=["action_unsupported"])
    entries = snapshot.entries(WTP_PROFILE) or {}
    types = []
    for state in (before, after):
        profile_name = state.get("wtp-profile")
        wtp_profile = entries.get(profile_name)
        platform = wtp_profile.section("platform") if wtp_profile is not None else None
        if platform is None or not platform.value("type"):
            raise Rejected(["both WTP profiles must identify their FortiAP model"],
                           reason_codes=["state_unreadable"])
        if _protected(protected, WTP_PROFILE, profile_name):
            raise Rejected(["the AP uses a protected WTP profile"], reason_codes=["clear_protected_target"])
        types.append(platform.value("type"))
    if types[0] != types[1]:
        raise Rejected(["the WTP profile is for a different FortiAP model"],
                       reason_codes=["action_unsupported"])
    if before["wtp-profile"] != after["wtp-profile"]:
        assignments = profile_vaps(snapshot, before["wtp-profile"]), profile_vaps(snapshot, after["wtp-profile"])
        if any(_protected(protected, VAP, vap) for names in assignments for vap in names):
            raise Rejected(["the profile change would affect a protected VAP"],
                           reason_codes=["clear_protected_target"])
    return []


def profile_vaps(snapshot, profile):
    """Resolve the profile's enabled SSID assignments from the controller configuration."""
    entry = snapshot.entries(WTP_PROFILE)[profile]
    vaps = snapshot.entries(VAP) or {}
    groups = snapshot.entries("wireless-controller vap-group") or {}
    assigned = set()
    for radio in RADIOS:
        node = entry.section(radio)
        if node is None or node.value("mode", "ap") != "ap" or node.value("vap-status", "enable") != "enable":
            continue
        mode = node.value("vap-all", "tunnel")
        if mode in ("tunnel", "bridge"):
            assigned.update(name for name, vap in vaps.items()
                            if vap.value("local-bridging", "disable") == ("enable" if mode == "bridge" else "disable"))
        elif mode == "manual":
            for name in node.values("vaps"):
                if name in vaps and name not in groups:
                    assigned.add(name)
                elif name in groups and name not in vaps and set(groups[name].values("vaps")) <= vaps.keys():
                    assigned.update(groups[name].values("vaps"))
                else:
                    raise _unreadable()
        else:
            raise _unreadable()
    return {name: vaps[name].value("ssid", name) for name in sorted(assigned)}


TABLES.update({
    WTP: TableHooks(WTP, changeset_step=False, managed_attrs=WTP_FIELDS, rest_permission="wifi",
                    rest_path="wireless-controller/wtp", rest_key="wtp-id", rest_verified=frozenset({"update"}),
                    render=render_ap, readback_parse=read_ap, prechecks=wtp_prechecks, impact=True),
    WTP_PROFILE: TableHooks(WTP_PROFILE, changeset_step=False, managed_attrs=RADIO_FIELDS, rest_permission="wifi",
                            rest_path="wireless-controller/wtp-profile", rest_key="name",
                            rest_verified=frozenset({"update"}), render=render_ap, readback_parse=read_ap,
                            predict=predict_radio, prechecks=radio_prechecks, impact=True),
})
