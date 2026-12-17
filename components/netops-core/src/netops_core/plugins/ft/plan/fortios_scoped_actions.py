"""Plans and readback for targeted FortiOS runtime actions."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime

from netops_core.api import Rejected
from netops_core.host import AdminRequests

QUARANTINE = "banned-ip"
ARP = "arp"
BGP = "bgp-soft-reset"
UPDATE = "fortiguard-update"
CLEAR_TABLES = (ARP, BGP, UPDATE)
TABLES = (QUARANTINE, *CLEAR_TABLES)
FIRMWARE = dict.fromkeys(TABLES, ("7.6.8 build3744",))
QUARANTINE_KIND = "fortios-banned-ip"
BANS = "diagnose user banned-ip list"
ARP_LIST = "get system arp"
GATEWAYS = "get router info routing-table database | grep ' via '"
SESSIONS = "get system admin list"
TIMEZONE = "get system global | grep '^timezone '"
STATUS = "diagnose autoupdate status"
VERSIONS = "diagnose autoupdate versions"
INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
TIMESTAMP = r"[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d \d{4}"
DATE_FORMAT = "%a %b %d %H:%M:%S %Y"
CAUSE_LABELS = dict.fromkeys(("ADMIN", "ADMINISTRATIVE"), "ADMIN") | {
    cause: cause for cause in ("DLP", "IPS", "AV", "DOS", "APP")
}
MAX_EXPIRY = 2**31 - 1


def refuse(message, code="clear_invalid_target"):
    return Rejected([message], reason_codes=[code])


def unreadable(scope):
    return refuse(f"the FortiOS {scope} readback is incomplete or unrecognised", "clear_readback_unreadable")


def _address(value, version=None):
    try:
        address = ipaddress.ip_address(value)
        if (str(address) != value or "%" in value or address.is_multicast or address.is_unspecified
                or address.is_loopback or value == "255.255.255.255"
                or (version is not None and address.version != version)
                or getattr(address, "ipv4_mapped", None) is not None):
            raise ValueError
    except ValueError:
        raise refuse("the target requires one canonical unicast IP address") from None
    return address


@dataclass(frozen=True)
class Target:
    table: str
    key: str
    op: str
    read: str
    write: str
    interface: str = ""
    address: str = ""
    expiry: int | None = None


def target(request, *, restore=None):
    table, key, op, changes = request.table, request.key, request.op, request.changes
    if table == QUARANTINE:
        _address(key)
        if op == "delete" and not changes:
            return Target(table, key, op, BANS, delete_ban(key))
        expiry = changes.get("expiry-seconds")
        if (op == "create" and set(changes) == {"expiry-seconds"} and type(expiry) is int
                and 0 <= expiry <= MAX_EXPIRY):
            write = add_ban(key, restore or {"expiry-seconds": expiry, "cause": "ADMIN"})
            return Target(table, key, op, BANS, write, expiry=expiry)
        raise refuse("banned-ip requires create with expiry-seconds or delete with empty changes")
    if op != "clear":
        raise refuse("FortiOS ARP, BGP and FortiGuard runtime actions require op clear")
    if request.endpoint_impact != key:
        raise refuse("endpoint_impact must name the affected FortiOS runtime request key", "endpoint_impact_required")
    if table == ARP and not changes:
        interface, _, ip = key.partition("@")
        if INTERFACE.fullmatch(interface) and interface.lower() not in {"all", "any"}:
            if key == interface:
                return Target(table, key, op, ARP_LIST, f"diagnose ip arp flush {interface}", interface)
            address = str(_address(ip, 4))
            return Target(table, key, op, ARP_LIST, f"diagnose ip arp delete {interface} {address}", interface, address)
    if table == BGP and set(changes) == {"direction"} and changes["direction"] in ("in", "out"):
        _address(key, 4)
        return Target(table, key, op, f"get router info bgp neighbors {key}",
                      f"execute router clear bgp ip {key} soft {changes['direction']}")
    if table == UPDATE and key == "fortiguard" and not changes:
        return Target(table, key, op, STATUS, "execute update-now")
    raise refuse("supply ARP interface[@IPv4], BGP IPv4 with direction in or out, or the fortiguard key")


def _lines(text):
    if re.search(r"--\s*more\s*--|\x1b|\ufffd", text, re.I):
        raise unreadable("runtime")
    return [line.strip() for line in text.splitlines() if line.strip()]


def _time(value):
    try:
        return datetime.strptime(value, DATE_FORMAT)
    except ValueError:
        raise unreadable("timestamp") from None


def ban_entry(text, ip):
    lines = _lines(text)
    if not lines or lines[0].split() != ["src-ip-addr", "created", "expires", "cause"]:
        raise unreadable("banned IP list")
    entries = {}
    for line in lines[1:]:
        row = re.fullmatch(rf"(\S+)\s+({TIMESTAMP})\s+({TIMESTAMP}|indefinite)\s+([A-Za-z][A-Za-z0-9 .()/-]*)", line)
        if row is None:
            raise unreadable("banned IP list")
        try:
            key = ipaddress.ip_address(row[1])
        except ValueError:
            raise unreadable("banned IP list") from None
        if key in entries:
            raise unreadable("banned IP list (duplicate address)")
        entries[key] = {"created": _time(row[2]).isoformat(),
                        "expires": "indefinite" if row[3] == "indefinite" else _time(row[3]).isoformat(),
                        "cause": CAUSE_LABELS.get(row[4].upper(), row[4].upper())}
    return entries.get(ipaddress.ip_address(ip))


def arp_entries(text, target):
    lines = _lines(text)
    if not lines or lines[0].split() != "Address Age(min) Hardware Addr Interface".split():
        raise unreadable("ARP table")
    entries = {}
    for line in lines[1:]:
        row = re.fullmatch(r"(\S+)\s+(\d+|-)\s+((?:[\da-fA-F]{2}:){5}[\da-fA-F]{2})\s+(\S+)", line)
        if row is None:
            raise unreadable("ARP table")
        try:
            ip = str(ipaddress.IPv4Address(row[1]))
        except ValueError:
            raise unreadable("ARP table") from None
        if row[4] != target.interface or target.address and ip != target.address:
            continue
        if ip in entries:
            raise unreadable("ARP table (duplicate address)")
        entries[ip] = {"mac": row[3].lower(), "dynamic": row[2] != "-"}
    return entries


def session_addresses(sessions):
    # A dual-stack socket can report an IPv4 peer as an IPv4-mapped IPv6 address.
    return {getattr(address, "ipv4_mapped", None) or address
            for _, local, source in sessions for address in (local, source)}


def protect_arp(target, sessions, gateways_text, protected, dedicated):
    ingress = {name.casefold() for interface, _, _ in sessions for name in re.split(r"[()]", interface) if name}
    endpoints = session_addresses(sessions)
    address = ipaddress.IPv4Address(target.address) if target.address else None
    for name in ("interface", "system interface"):
        ingress.update(item.casefold() for item in (protected or {}).get(name, ()))
    if dedicated or target.interface.casefold() in ingress or address in endpoints:
        raise refuse("the ARP target includes a management interface or session endpoint", "clear_protected_target")
    # ECMP and backup next hops can be on indented rows without their prefix repeated.
    for line in _lines(gateways_text):
        next_hop = re.search(r"\bvia (?P<ip>[\d.]+), (?P<interface>[^,)\s]+)", line)
        if next_hop is None:
            next_hop = re.search(r"\bvia (?P<interface>[^,)\s]+) tunnel (?P<ip>[\d.]+)(?: inactive)?,", line)
        if next_hop is None:
            raise unreadable("route gateways")
        try:
            gateway = ipaddress.IPv4Address(next_hop["ip"])
        except ValueError:
            raise unreadable("route gateways") from None
        interface = next_hop["interface"].casefold()
        if address == gateway or (address is None and target.interface.casefold() == interface):
            raise refuse("the ARP target includes a route gateway", "clear_protected_target")
    return endpoints


def bgp_neighbor(text, ip):
    lines = _lines(text)
    if not lines or lines == ["% No neighbor exist"]:
        return None
    heads = [re.match(r"BGP neighbor is ([\d.]+), remote AS (\d+(?:\.\d+)?),", line)
             for line in lines if line.startswith("BGP neighbor is ")]
    states = [re.fullmatch(r"BGP state = (Idle|Connect|Active|OpenSent|OpenConfirm|Established|Clearing|Deleted)"
                           r"(?:,.*)?", line) for line in lines if line.startswith("BGP state")]
    if len(heads) != 1 or heads[0] is None or heads[0][1] != ip or len(states) != 1 or states[0] is None:
        raise unreadable("BGP neighbor")
    return {"peer": ip, "remote_as": heads[0][2], "state": states[0][1]}


def update_state(status, versions, now):
    lines = _lines(status)
    availability = [line.partition(":")[2].strip() for line in lines if line.startswith("FDN availability:")]
    if len(availability) != 1 or not availability[0]:
        raise unreadable("FortiGuard status")
    packages = {}
    for block in re.split(r"\n[ \t]*\n", versions.strip()):
        rows = _lines(block)
        if len(rows) < 3 or not re.fullmatch(r"-+", rows[1]) or rows[0] in packages:
            raise unreadable("FortiGuard database versions")
        if rows[0] == "FDS Address" or not rows[2].startswith("Version:"):
            continue
        fields = dict(line.split(":", 1) for line in rows[2:] if ":" in line)
        attempt = fields.get("Last Update Attempt", "").strip()
        expiry = fields.get("Contract Expiry Date", "").strip()
        try:
            expired = expiry not in ("", "n/a") and datetime.strptime(expiry, "%a %b %d %Y").date() < now.date()
        except ValueError:
            raise unreadable("FortiGuard contract expiry") from None
        contract = "expired" if expired else "unlicensed" if expiry in ("", "n/a") else "valid"
        packages[rows[0]] = {"version": fields["Version"].strip(), "result": fields.get("Result", "").strip(),
                            "contract_expiry": expiry, "expired": expired,
                            "contract_status": contract,
                            "attempt": _time(attempt).isoformat() if re.fullmatch(TIMESTAMP, attempt) else attempt}
    if not packages or not any(package["attempt"] for package in packages.values()):
        raise unreadable("FortiGuard database versions")
    return {"fdn": availability[0], "packages": packages}


def _attempt(value):
    return value if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", value) else ""


def update_confirmed(before, after):
    changed = [package for name, package in after["packages"].items()
               if package["contract_status"] == "valid" and name in before["packages"]
               and _attempt(package["attempt"]) > _attempt(before["packages"][name]["attempt"])]
    return (after["fdn"].startswith("available at ") and bool(changed)
            and all(pkg["result"] in {"No Updates", "Updates Installed"} for pkg in changed))


def _epoch(stamp, zone):
    first = stamp.replace(tzinfo=zone)
    if first.utcoffset() != stamp.replace(tzinfo=zone, fold=1).utcoffset():
        raise ValueError
    return int(first.timestamp())


def ban_zone(text, *, code="undo_not_applicable"):
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    tz = re.fullmatch(r"timezone[ \t]+:[ \t]+([A-Za-z0-9_+/-]+)", text.strip())
    if tz is not None:
        try:
            return ZoneInfo(tz[1])
        except ZoneInfoNotFoundError:
            pass
    raise refuse("the FortiOS time zone could not be resolved", code)


def ban_times(entry, zone=None, now=None):
    if entry["cause"] not in CAUSE_LABELS.values():
        raise refuse("the original banned-IP cause cannot be restored", "undo_not_applicable")
    if entry["expires"] == "indefinite":
        return 0, 0
    try:
        created, expires = (datetime.fromisoformat(entry[name]) for name in ("created", "expires"))
        duration = _epoch(expires, zone) - _epoch(created, zone)
        remaining = _epoch(expires, zone) - _epoch(now, zone)
        if remaining <= 0 or not 1 <= duration <= MAX_EXPIRY:
            raise ValueError
    except ValueError:
        raise refuse("the original banned-IP expiry is elapsed or cannot be restored exactly", "undo_not_applicable") from None
    return duration, remaining


def delete_ban(ip):
    return f"diagnose user banned-ip delete src{_address(ip).version} {ip}"


def add_ban(ip, entry):
    expiry = entry.get("expires")
    seconds = f"<seconds remaining until {expiry}>" if expiry and expiry != "indefinite" else entry["expiry-seconds"]
    return f"diagnose user banned-ip add src{_address(ip).version} {ip} {seconds} {entry['cause'].lower()}"


def effect(record, target, before, after, dispatched_at, applied_at=None, zone=None):
    if target.table == QUARANTINE:
        record["readback"] = {"entry": after}
        expected = record["plan"]["predicted"]["after"]
        if expected is None:
            matched = after is None
        elif after is None or after["cause"] != expected["cause"]:
            matched = False
        elif target.expiry == 0:
            matched = after["expires"] == "indefinite"
        elif after["expires"] == "indefinite":
            matched = False
        else:
            matched = False
            try:
                created, expires = (_epoch(datetime.fromisoformat(after[name]), zone) for name in ("created", "expires"))
                start, end = _epoch(dispatched_at, zone), _epoch(applied_at, zone)
                if "expires" in expected:
                    drift = expires - _epoch(datetime.fromisoformat(expected["expires"]), zone)
                    record["readback"]["expiry_drift_seconds"] = drift
                    matched = start <= created <= end and drift == created - start
                else:
                    matched = start <= created <= end and expires - created == target.expiry
            except ValueError:
                pass
        return matched, None if matched else "the banned-IP result or expiry was not verified"
    record["readback"] = {"before": before, "after": after}
    if target.table == ARP:
        confirmed = all(ip not in after or after[ip]["mac"] != entry["mac"] for ip, entry in before.items())
        return confirmed, None if confirmed else "an original ARP entry is still present or has already been relearned"
    if target.table == BGP:
        confirmed = after is not None and after == before and after["state"] == "Established"
        return confirmed, None if confirmed else "the original BGP peer was not observed Established after the soft reset"
    confirmed = update_confirmed(before, after)
    return confirmed, None if confirmed else "no fresh successful database update was verified: " + after["fdn"]


def check_plan(plan):
    from types import SimpleNamespace

    before, after = (plan["predicted"][side] for side in ("before", "after"))
    table, op, key = (plan[name] for name in ("table", "op", "key"))
    command, = plan["commands"] if len(plan["commands"]) == 1 else ("",)
    changes, restore, inverse = {}, None, []
    invalid = refuse("the plan has an invalid FortiOS runtime operation")
    if plan["safeguard_id"] is not None:
        raise invalid
    if table == BGP:
        changes = {"direction": command.rsplit(" ", 1)[-1]}
    if table == QUARANTINE:
        if op == "create" and before is None and _ban_prediction(after):
            changes = {"expiry-seconds": after["expiry-seconds"]}
            restore = after if "expires" in after else None
            inverse = [delete_ban(key)]
        elif op == "delete" and after is None and _ban_prediction(before) and "expires" in before:
            inverse = [add_ban(key, before)]
        else:
            raise invalid
    request = SimpleNamespace(table=table, op=op, key=key, changes=changes, endpoint_impact=plan.get("endpoint_impact"))
    if command != target(request, restore=restore).write or inverse != plan["inverse"]:
        raise invalid


def _ban_prediction(state):
    if (not isinstance(state, dict) or type(state.get("expiry-seconds")) is not int
            or not 0 <= state["expiry-seconds"] <= MAX_EXPIRY):
        return False
    if set(state) == {"expiry-seconds", "cause"}:
        return state["cause"] == "ADMIN"
    if (set(state) != {"created", "expires", "cause", "expiry-seconds"}
            or state["cause"] not in CAUSE_LABELS.values()):
        return False
    try:
        created = datetime.fromisoformat(state["created"])
        if state["expires"] == "indefinite":
            return state["expiry-seconds"] == 0
        return state["expiry-seconds"] > 0 and created < datetime.fromisoformat(state["expires"])
    except (TypeError, ValueError):
        return False


def undo_request(record, plan, reason, *, request: AdminRequests):
    import json

    undo_create = plan["op"] == "create"
    expected = (record.get("readback") or {}).get("entry") if undo_create else None
    if undo_create and not isinstance(expected, dict):
        raise refuse("the original banned-IP entry has no verified identity", "undo_identity_mismatch")
    body = {"device": record["device"], "table": QUARANTINE, "key": plan["key"],
            "op": "delete" if undo_create else "create", "reason": reason,
            "user_request": f"undo of operation {record['change_id']}", "request_id": f"undo-{record['change_id']}",
            "changes": {} if undo_create else {"expiry-seconds": plan["predicted"]["before"]["expiry-seconds"]}}
    return request.parse_request(json.dumps(body).encode("utf-8")), expected
