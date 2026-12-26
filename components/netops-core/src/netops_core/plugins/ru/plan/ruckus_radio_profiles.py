"""Ruckus Unleashed WLAN operating profile and the single-radio action of the Ruckus adapter.

Table ``wlan-tuning`` is keyed by the WLAN name and changes the load balancing and the multicast and rate settings
of one WLAN that the Unleashed 200.15 CLI reference documents with an exact config-wlan syntax and a ``no`` form
(Configure WLAN Settings Commands):

* ``load-balancing`` / ``no load-balancing`` (listing ``Load Balancing``),
* ``ofdm-only`` / ``no ofdm-only`` (listing ``OFDM-Only State``),
* ``bss-minrate <NUMBER>`` / ``no bss-minrate`` (listing ``BSS Minrate``, measured as ``5.5 Mbps`` or ``Disabled``),
* ``directed-threshold <1-10>`` (listing ``Directed MC/BC Threshold``; 1 turns the function off). The reference states
  0-128, the AP accepts only 1 to 10 (measured). ``no directed-threshold`` returns it to 5, Admin always writes the
  explicit number.

``band-balancing`` is not offered: the AP accepts it on a WLAN only while it is enabled for the whole AP, which Admin
does not change. The listed value is foreign configuration bound by the rest digest.

``ofdm-only`` and ``bss-minrate`` together also set the management frame rate of the WLAN (``MANAGEMENT_RATES``,
measured). That is a predicted effect: the preview names it, the rest digest accepts exactly this rate on the changed
WLAN, and a change whose return could not restore the listed rates is refused. ``ofdm-only`` drops a ``bss-minrate`` it
does not allow, so Admin clears the minimum rate before it enables ``ofdm-only`` and types the wanted rate after it.

Table ``wlan-roaming`` handles neighbor reports, SmartRoam and multicast filtering. It keeps the SmartRoam
factor in the state even when disabled so undo can restore it. Existing ``wlan-tuning`` plans continue to
include these lines in their rest digest.

The reference documents no command that resets or restarts one radio of an AP. ``restart-ap <MAC>`` (debug context)
restarts the whole AP and ``radio 2.4|5 wlan-service disable`` (AP group context) is a persistent configuration of
every AP of a group, not a reset. Admin therefore refuses a single-radio reset (``radio_reset_undocumented``).
"""
from __future__ import annotations

import hashlib
import re

from netops_core.api import ATTRIBUTE_UNSUPPORTED, Rejected, VALUE_INVALID

TABLE = "wlan-tuning"
ROAMING_TABLE = "wlan-roaming"
TABLES = (TABLE, ROAMING_TABLE)
RADIO_RESET = "radio-reset"
RADIO_RESET_REASON = (
    "the Unleashed 200.15 CLI reference documents no command that resets one radio of an AP: restart-ap restarts the"
    " whole AP and radio 2.4|5 wlan-service is a persistent AP group setting, so Admin does not offer a radio reset")
# attribute -> the field of the WLAN listing (show wlan all)
FIELDS = {"load-balancing": "Load Balancing", "ofdm-only": "OFDM-Only State",
          "bss-minrate": "BSS Minrate", "directed-threshold": "Directed MC/BC Threshold"}
SWITCHES = ("load-balancing", "ofdm-only")
ROAMING_FIELDS = {"rrm-neigh-report": "802.11k Neighbor report", "mcast-filter": "Multicast Filter State",
                  "smart-roam": "SmartRoam"}
ROAMING_SWITCHES = ("rrm-neigh-report", "mcast-filter")
FIELD_GROUPS = {TABLE: FIELDS, ROAMING_TABLE: ROAMING_FIELDS}
# fixed order of the lines; the inverse writes the same order
ORDER = ("ofdm-only", "bss-minrate", "load-balancing", "directed-threshold")
MINRATE_LISTED = re.compile(r"^([1-9][0-9]?)\.([05]) Mbps$")
MANAGEMENT_RATE_FIELDS = ("Tx. Rate of Management Frame(2.4GHz)", "Tx. Rate of Management Frame(5GHz)")
MINRATES = ("disabled", "2", "5.5", "12")
# the two attributes that decide the management frame rates
RATE_ATTRIBUTES = ("ofdm-only", "bss-minrate")
# (ofdm-only, bss-minrate) -> the management frame rates (2.4 GHz, 5 GHz) the AP sets with them (R610, 200.15.6.212
# build 27)
MANAGEMENT_RATES = {("disabled", "disabled"): ("2.0Mbps", "6.0Mbps"), ("disabled", "2"): ("2.0Mbps", "6.0Mbps"),
                    ("disabled", "5.5"): ("5.5Mbps", "6.0Mbps"), ("disabled", "12"): ("12.0Mbps", "12.0Mbps"),
                    ("enabled", "disabled"): ("6.0Mbps", "6.0Mbps"), ("enabled", "12"): ("12.0Mbps", "12.0Mbps")}
THRESHOLD = re.compile(r"^(?:[1-9]|10)$")
SMARTROAM_LISTED = re.compile(r"^(Enabled|Disabled)\s+Roam-factor\s*=\s*(10|[1-9])$")
SMARTROAM = re.compile(r"^(enabled|disabled):(10|[1-9])$")


def listed_state(values: dict, table: str = TABLE) -> tuple[dict, list]:
    """The profile state of one WLAN block of the listing and the values the profile cannot write back."""
    state, unsupported = {}, []
    for name, field in FIELD_GROUPS[table].items():
        value = values.get(field)
        if value is None:
            unsupported.append("%s not listed" % field)
            continue
        if name in SWITCHES or name in ROAMING_SWITCHES:
            if value.lower() in ("enabled", "disabled"):
                state[name] = value.lower()
            else:
                unsupported.append("%s %s" % (field, value))
        elif name == "smart-roam":
            found = SMARTROAM_LISTED.fullmatch(value)
            if found:
                state[name] = "%s:%s" % (found.group(1).lower(), found.group(2))
            else:
                unsupported.append("SmartRoam state or roam factor is unreadable")
        elif name == "bss-minrate":
            found = MINRATE_LISTED.fullmatch(value)
            if value == "Disabled":
                state[name] = "disabled"
            elif found:
                state[name] = found.group(1) + ("" if found.group(2) == "0" else ".5")
            else:
                unsupported.append("%s %s" % (field, value))
        elif THRESHOLD.fullmatch(value):
            state[name] = value
        else:
            unsupported.append("%s %s" % (field, value))
    return state, unsupported


def entries(snapshot, entry_class, table: str) -> dict:
    found = {}
    for name, block in snapshot.wlans.items():
        entry = entry_class(name)
        entry.attributes, entry.unsupported = listed_state(block["values"], table)
        entry.lines = [line for line in block["lines"] if not _own_line(line, table)]
        found[name] = entry
    return found


def _own_line(line: str, table: str) -> bool:
    field = line.strip().split("=", 1)[0].strip()
    return field in FIELD_GROUPS[table].values()


def _pair(state: dict) -> tuple:
    return tuple(state.get(name) for name in RATE_ATTRIBUTES)


def _rates_follow(values: dict) -> bool:
    """Whether the management frame rates of a WLAN are the ones its ofdm-only and bss-minrate set."""
    state, _unsupported = listed_state(values)
    return MANAGEMENT_RATES.get(_pair(state)) == tuple(values.get(field) for field in MANAGEMENT_RATE_FIELDS)


def management_rate_effect(values: dict, plan: dict) -> str | None:
    """The effect of an ofdm-only or bss-minrate change on the management frame rate of the WLAN, for the preview; None
    for a plan without such a change. Refuses a change whose return could not restore the rates the WLAN has now."""
    if plan["table"] != TABLE:
        return None
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    changed = [name for name in RATE_ATTRIBUTES if before.get(name) != after.get(name)]
    if not changed:
        return None
    if not _rates_follow(values):
        raise Rejected(["the WLAN has OFDM-Only State %s and BSS Minrate %s with the management frame rates %s (2.4 GHz)"
                        " and %s (5 GHz); Admin cannot restore this combination after a change of ofdm-only or bss-minrate"
                        % tuple(values.get(field, "not listed") for field in (
                            *(FIELDS[name] for name in RATE_ATTRIBUTES), *MANAGEMENT_RATE_FIELDS))],
                       reason_codes=["bss_minrate_not_restorable"])
    was, will = MANAGEMENT_RATES[_pair(before)], MANAGEMENT_RATES[_pair(after)]
    text = ("%s also set%s the management frame rate of WLAN %s: 2.4 GHz %s -> %s, 5 GHz %s -> %s; the return restores it"
            % (" and ".join(changed), "" if len(changed) > 1 else "s", plan["key"], was[0], will[0], was[1], will[1]))
    if changed == ["ofdm-only"] and after["ofdm-only"] == "enabled" and after["bss-minrate"] != "disabled":
        text += "; bss-minrate is cleared before ofdm-only and set again"
    return text


def rest_digest(snapshot, key: str, table: str, *, legacy=False) -> str:
    """Every other WLAN as listed and the lines of this WLAN outside the profile. The management frame rates of this
    WLAN are left out only while they are the ones its own settings set, so any other rate is a change outside the plan."""
    rows = []
    follows = table == TABLE and not legacy and key in snapshot.wlans and _rates_follow(snapshot.wlans[key]["values"])

    def own(line):
        field = line.strip().split("=", 1)[0].strip()
        return (_own_line(line, table) or follows and field in MANAGEMENT_RATE_FIELDS
                or legacy and table == TABLE and field == "Band Balancing")  # an attribute of the table up to 1.0.27

    for name in sorted(snapshot.wlans):
        rows.append("WLAN %s" % name)
        rows.extend(line for line in snapshot.wlan_lines(name, legacy=legacy) if name != key or not own(line))
    return hashlib.sha256(("%s\n%s\n" % (snapshot.firmware, table) + "\n".join(rows)).encode("utf-8")).hexdigest()


def _line(name: str, value: str) -> str:
    if name in SWITCHES or name in ROAMING_SWITCHES:
        return name if value == "enabled" else "no %s" % name
    if name == "bss-minrate":
        return "no bss-minrate" if value == "disabled" else "bss-minrate %s" % value
    return "directed-threshold %s" % value


def _tuning_lines(assign: dict, source: dict) -> list:
    """The lines of the values the WLAN does not have yet. ofdm-only is enabled only on a WLAN without a minimum rate:
    every line then has the answer and the effect measured on the AP."""
    wanted = {name: value for name, value in assign.items() if source.get(name) != value}
    lines, rate = [], source.get("bss-minrate", "disabled")
    if wanted.get("ofdm-only") == "enabled" and rate != "disabled":
        lines.append("no bss-minrate")
        if wanted.setdefault("bss-minrate", rate) == "disabled":
            del wanted["bss-minrate"]
    return lines + [_line(name, wanted[name]) for name in ORDER if name in wanted]


def render_update(key: str, assign: dict, remove: list, table: str, *, source=None) -> list:
    if remove:
        raise Rejected(["WLAN tuning attributes are set explicitly, never removed: %s" % ", ".join(sorted(remove))],
                       reason_codes=[ATTRIBUTE_UNSUPPORTED])
    lines = (_tuning_lines(assign, source or {}) if table == TABLE
             else [_line(name, assign[name]) for name in ROAMING_SWITCHES if name in assign])
    if "smart-roam" in assign:
        if SMARTROAM.fullmatch(assign["smart-roam"]) is None:
            raise Rejected(["SmartRoam needs enabled or disabled with a factor from 1 to 10"],
                           reason_codes=[VALUE_INVALID])
        status, _, factor = assign["smart-roam"].partition(":")
        previous = (source or {}).get("smart-roam", "").partition(":")[2]
        if status == "enabled" or (previous and previous != factor):
            lines.append("smart-roam %s" % factor)
        if status == "disabled":
            lines.append("no smart-roam")
    return ["config", "wlan %s" % key] + lines + ["end", "exit"]


def prechecks(op: str, changes: dict, before, after) -> list:
    reasons = []
    if op != "update":
        return ["the WLAN tuning of a WLAN is only updated; create and delete the WLAN with table wlan"]
    for name, value in changes.items():
        if value is None:
            reasons.append("%s cannot be removed; name its value" % name)
        elif name == "bss-minrate" and value not in MINRATES:
            raise Rejected(["bss-minrate accepts only the rates verified on the device: %s" % ", ".join(MINRATES)],
                           reason_codes=["bss_minrate_unsupported"])
        elif name == "directed-threshold" and not THRESHOLD.fullmatch(value):
            reasons.append("directed-threshold is a number from 1 to 10; 1 turns the function off")
    # a pair the WLAN already has is left alone, so a change of another setting and its return stay possible
    if (any(name in changes for name in RATE_ATTRIBUTES) and _pair(before) != _pair(after)
            and after["bss-minrate"] in MINRATES and _pair(after) not in MANAGEMENT_RATES):
        raise Rejected(["the AP does not accept bss-minrate %s together with ofdm-only; with ofdm-only enabled set"
                        " bss-minrate to disabled or 12 in the same change" % after["bss-minrate"]],
                       reason_codes=["ofdm_only_bss_minrate_conflict"])
    if "smart-roam" in changes and changes["smart-roam"] is not None:
        was, _, old_factor = before["smart-roam"].partition(":")
        will, _, new_factor = after["smart-roam"].partition(":")
        if old_factor != new_factor and was == will == "disabled":
            reasons.append("the SmartRoam factor cannot change between two disabled states")
    return reasons


def refuse_radio_reset() -> None:
    raise Rejected([RADIO_RESET_REASON], reason_codes=["radio_reset_undocumented"])
