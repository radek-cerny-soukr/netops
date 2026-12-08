"""Ruckus Unleashed WLAN operating profile (R30) and the single-radio action (RUC-06) of the Ruckus adapter.

Table ``wlan-tuning`` is keyed by the WLAN name and changes the client steering and the multicast and rate settings
of one WLAN that the Unleashed 200.15 CLI reference documents with an exact config-wlan syntax and a ``no`` form
(Configure WLAN Settings Commands):

* ``band-balancing`` / ``no band-balancing`` (listing ``Band Balancing``),
* ``load-balancing`` / ``no load-balancing`` (listing ``Load Balancing``),
* ``ofdm-only`` / ``no ofdm-only`` (listing ``OFDM-Only State``),
* ``bss-minrate <NUMBER>`` / ``no bss-minrate`` (listing ``BSS Minrate``, measured as ``5.5 Mbps`` or ``Disabled``),
* ``directed-threshold <0-128>`` (listing ``Directed MC/BC Threshold``; the reference states ``no directed-threshold``
  returns it to 5, Admin always writes the explicit number).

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

from netops_admin.errors import Rejected

TABLE = "wlan-tuning"
ROAMING_TABLE = "wlan-roaming"
TABLES = (TABLE, ROAMING_TABLE)
RADIO_RESET = "radio-reset"
RADIO_RESET_REASON = (
    "the Unleashed 200.15 CLI reference documents no command that resets one radio of an AP: restart-ap restarts the"
    " whole AP and radio 2.4|5 wlan-service is a persistent AP group setting, so Admin does not offer a radio reset")
# attribute -> the field of the WLAN listing (show wlan all)
FIELDS = {"band-balancing": "Band Balancing", "load-balancing": "Load Balancing", "ofdm-only": "OFDM-Only State",
          "bss-minrate": "BSS Minrate", "directed-threshold": "Directed MC/BC Threshold"}
SWITCHES = ("band-balancing", "load-balancing", "ofdm-only")
ROAMING_FIELDS = {"rrm-neigh-report": "802.11k Neighbor report", "mcast-filter": "Multicast Filter State",
                  "smart-roam": "SmartRoam"}
ROAMING_SWITCHES = ("rrm-neigh-report", "mcast-filter")
FIELD_GROUPS = {TABLE: FIELDS, ROAMING_TABLE: ROAMING_FIELDS}
# fixed order of the lines; the inverse writes the same order
ORDER = ("ofdm-only", "bss-minrate", "band-balancing", "load-balancing", "directed-threshold")
MINRATE_LISTED = re.compile(r"^([1-9][0-9]?)\.([05]) Mbps$")
MINRATE = re.compile(r"^(?:disabled|[1-9][0-9]?(?:\.5)?)$")
THRESHOLD = re.compile(r"^(?:0|[1-9][0-9]{0,2})$")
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
        elif THRESHOLD.fullmatch(value) and int(value) <= 128:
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


def rest_digest(snapshot, key: str, table: str, *, legacy=False) -> str:
    """Every other WLAN as listed and the lines of this WLAN outside the profile."""
    rows = []
    for name in sorted(snapshot.wlans):
        rows.append("WLAN %s" % name)
        rows.extend(line for line in snapshot.wlan_lines(name, legacy=legacy) if name != key or not _own_line(line, table))
    return hashlib.sha256(("%s\n%s\n" % (snapshot.firmware, table) + "\n".join(rows)).encode("utf-8")).hexdigest()


def _line(name: str, value: str) -> str:
    if name in SWITCHES or name in ROAMING_SWITCHES:
        return name if value == "enabled" else "no %s" % name
    if name == "bss-minrate":
        return "no bss-minrate" if value == "disabled" else "bss-minrate %s" % value
    return "directed-threshold %s" % value


def render_update(key: str, assign: dict, remove: list, table: str, *, source=None) -> list:
    if remove:
        raise Rejected(["WLAN tuning attributes are set explicitly, never removed: %s" % ", ".join(sorted(remove))])
    order = ORDER if table == TABLE else ROAMING_SWITCHES
    lines = [_line(name, assign[name]) for name in order if name in assign]
    if "smart-roam" in assign:
        if SMARTROAM.fullmatch(assign["smart-roam"]) is None:
            raise Rejected(["SmartRoam needs enabled or disabled with a factor from 1 to 10"])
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
        elif name == "bss-minrate" and not MINRATE.fullmatch(value):
            reasons.append("bss-minrate is disabled or a rate in Mbps (for example 2, 5.5, 12)")
        elif name == "directed-threshold" and not (THRESHOLD.fullmatch(value) and int(value) <= 128):
            reasons.append("directed-threshold is a number from 0 to 128")
    if "smart-roam" in changes and changes["smart-roam"] is not None:
        was, _, old_factor = before["smart-roam"].partition(":")
        will, _, new_factor = after["smart-roam"].partition(":")
        if old_factor != new_factor and was == will == "disabled":
            reasons.append("the SmartRoam factor cannot change between two disabled states")
    return reasons


def refuse_radio_reset() -> None:
    raise Rejected([RADIO_RESET_REASON], reason_codes=["radio_reset_undocumented"])
