"""Scoped wireless-controller observations and FortiAP station control."""
from __future__ import annotations

from dataclasses import dataclass
import re

from netops_admin.errors import Rejected

CLIENT = "wireless-client"
STATIONS = "diagnose wireless-controller wlac -c sta"
BSS = "diagnose wireless-controller wlac -c vap"
KICK = "diagnose wireless-controller wlac kickmac "
MAC = r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}"
SERIAL = r"[A-Z0-9]{12,17}"
NAME = r"[A-Za-z0-9_.-]{1,35}"
STA_HEAD = re.compile(r"-+STA\s+(\d+)-+")
STA_TOTAL = re.compile(r"-+Total\s+(\d+) STAs-+")
VAP_HEADER = "bssid ssid intf wtp-id vfid:ip-port rId wId".split()
VAP_ROW = re.compile(
    rf"({MAC})\s+.+?\s+({NAME})\s+({SERIAL})\s+ws \(0-[\d.]+:\d+\)\s+(\d+)\s+\d+",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class StationTarget:
    key: str
    write: str


def station_target(key, changes):
    if (changes or not re.fullmatch(MAC, key, re.IGNORECASE) or key == "00:00:00:00:00:00"
            or int(key[:2], 16) & 1):
        raise Rejected(["FortiOS Wi-Fi deauthentication requires one unicast MAC and empty changes"],
                       reason_codes=["clear_invalid_target"])
    return StationTarget(key.lower(), KICK + key.lower())


def unreadable():
    return Rejected(["the wireless-controller association or VAP list is incomplete"],
                   reason_codes=["clear_readback_unreadable"])


def stations(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or not (total := STA_TOTAL.fullmatch(lines[-1])):
        raise unreadable()
    records = []
    for line in lines[:-1]:
        if (head := STA_HEAD.fullmatch(line)) is not None:
            if int(head[1]) != len(records) + 1:
                raise unreadable()
            records.append({})
            continue
        name, sep, value = line.partition(":")
        if not records or not sep or not name.strip():
            raise unreadable()
        name, value = name.strip(), value.strip()
        if name in ("STA mac", "bssid", "rId", "aId", "wtp"):
            if name in records[-1]:
                raise unreadable()
            records[-1][name] = value
    if len(records) != int(total[1]):
        raise unreadable()
    rows = {}
    for record in records:
        if any(not re.fullmatch(MAC, record.get(name, ""), re.IGNORECASE) for name in ("STA mac", "bssid")):
            raise unreadable()
        wtp = re.fullmatch(r"0-[\d.]+:[0-9]+(?:,([0-9]+),[0-9]+)?", record.get("wtp", ""))
        if wtp is None:
            raise unreadable()
        radio = record.get("rId", wtp[1])
        association_id = record.get("aId")
        if (radio is None or not re.fullmatch(r"[0-9]+", radio)
                or (wtp[1] is not None and radio != wtp[1])
                or (association_id is not None and not re.fullmatch(r"[0-9]+", association_id))):
            raise unreadable()
        mac = record["STA mac"].lower()
        if mac in rows:
            raise unreadable()
        rows[mac] = {"mac": mac, "bssid": record["bssid"].lower(), "radio": int(radio) + 1}
        if association_id is not None:
            rows[mac]["association_id"] = int(association_id)
    return rows


def bss(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or lines[0].split() != VAP_HEADER:
        raise unreadable()
    records = {}
    for line in lines[1:]:
        match = VAP_ROW.fullmatch(line)
        if not match or match[1].lower() in records:
            raise unreadable()
        records[match[1].lower()] = {"vap": match[2], "ap": match[3], "radio": int(match[4]) + 1}
    return records


def station_scope(station, bssids, protected):
    access_point = bssids.get(station["bssid"])
    if access_point is None or access_point["radio"] != station["radio"]:
        raise unreadable()
    guarded = {name.casefold() for table in ("interface", "wireless-controller wtp", "wireless-controller vap")
               for name in (protected or {}).get(table, ())}
    if guarded.intersection((access_point["ap"].casefold(), access_point["vap"].casefold())):
        raise Rejected(["the station is on a protected access point or VAP"],
                       reason_codes=["clear_protected_target"])
    return station | access_point
