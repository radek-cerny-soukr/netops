"""Shared FortiOS health, flow and VPN triage parsers."""

from datetime import datetime
import re

from netops_core import platforms
from netops_core.api import Unparsed, UnsupportedPlatform
from netops_core.host import HelperTriageHealth
from netops_core.read.triage_health import (
    REASONS, _lines, _utc, missing_read,
    FAULT_FOUND, INCOMPLETE, NO_FAULT, VERDICTS, _keep_unparsed, _key, _nonblank_lines, _once, key,
)

from ._vpn_health import (
    IDENTITIES, firmware_fields, firmware_support, identity, in_vdom, vdom_fields, vdom_scope,
)
from .fortios_vdom import DATA_SCOPES


SDWAN_NOT_RUNNING = ("SD-WAN health monitor is not running.", "SD-WAN daemon is not running.")
STEPS = (
    ("identity", "system_status"),
    ("resources", "conserve_state"),
    ("resources", "performance"),
    ("sessions", "session_stats"),
    ("ha", "ha_status"),
    ("ha", "ha_checksum"),
    ("ntp", "ntp_status"),
    ("updates", "autoupdate_versions"),
    ("links", "physical_interfaces"),
    ("links", "sdwan_health"),
)
PLANNED_READS = len(STEPS)
REQUIRED = frozenset({"system_status", "conserve_state", "performance", "session_stats", "ha_status",
                      "ntp_status", "autoupdate_versions", "physical_interfaces"})


def multi_vdom(found):
    return bool(found) and found.get("vdom_mode") == "multiple" and found.get("vdom") is not None


def ports_of_vdom(ports, answer, vdom):
    """The physical ports of one VDOM and the count of the others, owners from `show system interface`.

    Measured (verification): `get system interface physical` lists the ports of every VDOM in any VDOM context.
    The engine reads `show system interface` (set vdom) in the same context and passes `interface_vdoms`;
    without it, or for a port it does not name, None (the ports are not assigned to the VDOM).
    """
    owners = answer.get("interface_vdoms")
    if not isinstance(owners, dict) or any(port["name"] not in owners for port in ports):
        return None
    kept = [port for port in ports if owners[port["name"]] == vdom]
    return kept, len(ports) - len(kept)


def ha_checksum(text):
    members = {}
    current = None
    block = None
    for line in _lines(text):
        stripped = line.strip()
        header = re.fullmatch(r"=+ (\S+) =+", stripped)
        if header:
            current = header.group(1)
            if current in members:
                raise Unparsed()
            members[current] = {}
            block = None
            continue
        if current is None or not stripped:
            continue
        if stripped in ("checksum", "debugzone"):
            block = stripped
            continue
        row = re.fullmatch(r"([A-Za-z0-9_.-]+): ((?:[0-9a-f]{2} ){15}[0-9a-f]{2})", stripped)
        if block == "checksum" and row:
            members[current][row.group(1)] = row.group(2)
    if len(members) < 2 or any(not {"global", "all"} <= set(rows) for rows in members.values()):
        raise Unparsed()
    return {"members": members}


def ntp_status(text):
    found = _once(r"^synchronized: (yes|no), ntpsync: (enabled|disabled)\b", text)
    servers = [{"server": name, "address": address, "state": state} for name, address, state in
               re.findall(r"(?m)^[^\S\n]*ipv[46] server\(([^)\s]*)\)\s+([0-9A-Fa-f:.]+)\s+--\s+([a-z]+)", text)]
    return {"synchronized": found[0], "ntpsync": found[1], "servers": servers}


def _expiry(value):
    if value == "n/a":
        return None
    try:
        return datetime.strptime(" ".join(value.split()), "%a %b %d %Y").date()
    except ValueError:
        raise Unparsed() from None


def _metric(name, rest):
    found = re.search(name + r"\(([\d.]+)%?\)", rest)
    return float(found.group(1)) if found else None


def sdwan_health(text):
    members = []
    check = None
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        head = re.fullmatch(r"Health Check\(([^()]+)\):", stripped)
        if head:
            check = head.group(1)
            continue
        seq = re.fullmatch(r"Seq\((\d+)(?: ([^()]+))?\): state\((alive|dead)\)(.*)", stripped)
        if not seq or check is None:
            raise Unparsed()
        rest = seq.group(4)
        members.append({"health_check": check, "seq": int(seq.group(1)), "member": seq.group(2),
                        "state": seq.group(3), "packet_loss": _metric("packet-loss", rest),
                        "latency": _metric("latency", rest), "jitter": _metric("jitter", rest)})
    if not members:
        raise Unparsed()
    return members


_NEXT = {
    "F-CONSERVE-ON": ("hardware_memory", "memory detail behind conserve mode"),
    "F-MEM-RED": ("hardware_memory", "memory detail behind the red threshold"),
    "F-MEM-EXTREME": ("hardware_memory", "memory detail behind the extreme threshold"),
    "F-HA-CHECKSUM": ("ha_checksum", "Admin Guide: synchronization can take minutes; repeat the checksum read"),
}


def run(read, clock, host: HelperTriageHealth, *, conserve, session_stats, findings_for):
    """Host parsers and the three supplied pure functions must signal unparsed data with api.Unparsed."""
    parsers = {
        "conserve_state": conserve, "performance": host.performance, "session_stats": session_stats,
        "ha_status": host.ha_status, "ha_checksum": ha_checksum, "ntp_status": ntp_status,
        "autoupdate_versions": host.autoupdate_versions, "physical_interfaces": host.physical_interfaces,
        "sdwan_health": sdwan_health,
    }
    started = clock()
    missing = []
    parsed = {}
    sources = {}
    captured = {}
    checked = []
    first = read("system_status")
    if not first.get("ok"):
        raise UnsupportedPlatform("config_platform_not_supported: the identity read failed")
    ident = host.identity(first["text"])
    device = platforms.device_identity("fortios", ident["version"], ident["product"], build=ident["build"])
    support = host.firmware_support(ident, IDENTITIES, "triage_health")
    scope = host.vdom_scope(first["text"])
    multiple = multi_vdom(scope)
    data_scopes = {}
    coverage = {}
    other_vdom_ports = None
    ha_reason = None
    for area, query in STEPS[1:]:
        if query == "ha_checksum":
            if ha_reason is not None:
                # The refused ha_status's reason, with its error_code and error when it has them.
                missing.append({**ha_reason, "step": query})
                continue
            if (parsed["ha_status"]["mode"] or "").lower() == "standalone":
                missing.append({"step": query, "reason": "not_applicable"})
                continue
        moment = clock()
        answer = read(query)
        captured[query] = moment
        if not answer.get("ok"):
            missing.append(missing_read(query, answer))
        elif not in_vdom(scope, answer):
            missing.append({"step": query, "reason": "vdom_unverified"})
        elif not answer["text"].strip():
            missing.append({"step": query, "reason": "not_applicable" if query == "sdwan_health" else "empty"})
        elif query == "sdwan_health" and answer["text"].strip() in SDWAN_NOT_RUNNING:
            missing.append({"step": query, "reason": "not_applicable"})
        else:
            sources[query] = {"call": "triage_health", "query": query,
                              "content_sha256": answer["content_sha256"], "captured_at": _utc(moment)}
            data_scope = DATA_SCOPES.get(query, answer.get("data_scope", "vdom"))
            try:
                options = {"identity": device} if query == "physical_interfaces" else {}
                parsed[query] = parsers[query](answer["text"], **options)
            except Unparsed:
                missing.append({"step": query, "reason": "unparsed"})
                if not multiple or data_scope not in ("all_vdoms", "unverified"):
                    _keep_unparsed(coverage, query, _nonblank_lines(answer["text"]))
            else:
                if multiple and data_scope in ("all_vdoms", "unverified"):
                    # A listing of every VDOM: only the ports assigned to this VDOM are its links.
                    assigned = ports_of_vdom(parsed[query], answer, scope["vdom"]) \
                        if query == "physical_interfaces" else None
                    if assigned is None:
                        del parsed[query]
                        sources.pop(query, None)
                        missing.append({"step": query, "reason": "vdom_membership_unverified"})
                        continue
                    parsed[query], other_vdom_ports = assigned
                    data_scope = "vdom"
                if multiple:
                    data_scopes[query] = data_scope
                checked.append(query)
        if query == "ha_status" and "ha_status" not in parsed:
            ha_reason = {key: value for key, value in missing[-1].items() if key in ("reason", "error_code", "error")}
    findings = findings_for(parsed, sources, captured)
    if multiple:
        for item in findings:
            # Each finding names the scope of the data it was found in (device-wide or this VDOM).
            item["data_scope"] = data_scopes.get(item["sources"][0]["query"], "vdom")
    gaps = [item for item in missing if item["reason"] != "not_applicable"]
    absent = [query for query in REQUIRED - {"system_status"} if query not in parsed]
    if gaps or absent:
        verdict = INCOMPLETE
    elif findings:
        verdict = FAULT_FOUND
    else:
        verdict = NO_FAULT
    conserve_data = parsed.get("conserve_state")
    ha = parsed.get("ha_status")
    chain = {
        "resources": {"conserve": conserve_data, "performance": parsed.get("performance")},
        "sessions": parsed.get("session_stats"),
        "ha": {"mode": ha["mode"] if ha else None,
               "health_status": ha["health_status"] if ha else None,
               "warnings": ha["warnings"] if ha else None,
               "checksum": parsed.get("ha_checksum")},
        "ntp": parsed.get("ntp_status"),
        "updates": parsed.get("autoupdate_versions"),
        "links": {"physical": parsed.get("physical_interfaces"), "sdwan": parsed.get("sdwan_health")},
    }
    if multiple:
        # Multi-VDOM: every part names the scope of its data; device-wide counters are not data of the VDOM.
        if chain["sessions"] is not None:
            chain["sessions"] = {**chain["sessions"], "data_scope": data_scopes["session_stats"]}
        if other_vdom_ports is not None:
            chain["links"]["other_vdom_ports"] = other_vdom_ports
    next_steps = []
    for item in findings:
        step = _NEXT.get(item["id"])
        if step and not any(existing["arguments"]["query"] == step[0] for existing in next_steps):
            next_steps.append({"tool": "ssh_read", "arguments": {"platform": "fortinet", "query": step[0]},
                               "why": step[1]})
    return {
        "ok": True,
        "identity": ident,
        **vdom_fields(scope),
        **({"data_scopes": {"system_status": "device", **data_scopes}} if multiple else {}),
        "started_at": _utc(started),
        "finished_at": _utc(clock()),
        "chain": chain,
        "findings": findings,
        "hypotheses": [],
        "next_steps": next_steps,
        "missing": missing,
        "coverage": coverage,
        "checked": ["system_status"] + checked,
        "verdict": verdict,
        **firmware_fields(support),
    }


CRASH_LOG_QUERY = "crash_log"


_CRASH_ENTRY = re.compile(r"(\d+): (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?: (.*?))?[ \t]*")
_CRASH_INTERVAL = re.compile(r"[ \t]*Crash log interval is (\d+) seconds[ \t]*")
_CRASH_MAX = re.compile(r"[ \t]*Max crash log line number: (\d+)[ \t]*")
_CRASH_KILLED = re.compile(r"the killed daemon is (\S+?): (?:pid=\d+ )?status=(0x[0-9a-fA-F]+)")


def crash_log(text, start, end):
    """Parse `diagnose debug crashlog read` (80F / FortiOS 8.0.2 build0251).

    Every line is `<n>: <YYYY-MM-DD hh:mm:ss> <text>`; a long record continues on further numbered lines. The
    trailer names the crash log interval and the maximum line number. Entries whose line starts in [start, end)
    are returned; the counts and the per-daemon kill summary cover the whole output. No entry is `empty` (a read
    the device refused never reaches this parser: ssh_read reports it as an error). A line of another shape makes
    the state incomplete. Times are the device wall clock and need not be in order (clock changes, HA members).
    """
    entries, page, unreadable, position = 0, [], 0, 0
    interval = maximum = first = last = None
    kills = {}
    for raw in text.splitlines(keepends=True):
        line_start, position = position, position + len(raw.encode("utf-8"))
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        entry = _CRASH_ENTRY.fullmatch(line)
        if entry:
            entries += 1
            message = entry[3] or ""
            first = first or entry[2]
            last = entry[2]
            killed = _CRASH_KILLED.search(message)
            if killed:
                item = kills.setdefault(killed[1], {"daemon": killed[1], "count": 0, "nonzero_status": 0,
                                                    "last_time": None})
                item["count"] += 1
                item["nonzero_status"] += int(killed[2], 16) != 0
                item["last_time"] = entry[2]
            if start <= line_start < end:
                page.append({"line": int(entry[1]), "time": entry[2], "text": message})
            continue
        found = _CRASH_INTERVAL.fullmatch(line) or _CRASH_MAX.fullmatch(line)
        if found and found.re is _CRASH_INTERVAL and interval is None:
            interval = int(found[1])
        elif found and found.re is _CRASH_MAX and maximum is None:
            maximum = int(found[1])
        else:
            unreadable += 1
    state = "incomplete" if unreadable else "ok" if entries else "empty"
    return {"state": state, "total_lines": entries, "unreadable_lines": unreadable,
            "first_time": first, "last_time": last, "interval_seconds": interval, "max_lines": maximum,
            "full": bool(maximum) and entries >= maximum,
            "daemon_kills": sorted(kills.values(), key=lambda item: (-item["count"], item["daemon"])),
            "entries": page,
            "time_note": "Times are the FortiGate wall clock without a time zone, in the order the log stores them."}
