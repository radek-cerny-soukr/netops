"""Bounded FortiADC TLS counter resets and IPv4 neighbor flushes."""
from dataclasses import dataclass
from ipaddress import IPv4Address, ip_address
import re

from . import fortiadc, fortiadc_management_profiles as management, fortiadc_plan
from netops_core.api import Rejected

ARP = "arp-flush"
DOS = "dos-counters"
TLS = {
    "tls-handshake-counters": "ssl-handshake-n-record-statistics",
    "tls-session-counters": "ssl-client-side-session-statistics",
}
TABLES = frozenset((ARP, DOS, *TLS))
ARP_READ = "diagnose netlink neighbor list"
ARP_DELETE = "diagnose netlink neighbor delete"
ARP_DELETE_FIRMWARE = frozenset({"7.6.7 build0676"})
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,34}")
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.I)


@dataclass(frozen=True)
class CounterAction:
    table: str
    key: str

    def commands(self, before, firmware):
        if self.table == ARP:
            if firmware in ARP_DELETE_FIRMWARE:
                return [f"{ARP_DELETE} {self.key} {IPv4Address(address)}" for address, _ in before["entries"]]
            return [f"diagnose netlink neighbor flush {self.key}"]
        return [f"execute {TLS[self.table]} clean virtual-server {self.key}"]

    @property
    def listing(self):
        if self.table == ARP:
            return ARP_READ
        return f"execute {TLS[self.table]} show virtual-server {self.key}"


def target(request):
    if request.table == DOS:
        raise Rejected(["FortiADC exposes DoS counter reads without a documented scoped reset"],
                       reason_codes=["action_unsupported"])
    if request.changes or not NAME.fullmatch(request.key):
        raise Rejected(["FortiADC counter clear needs one interface or virtual server and empty changes"],
                       reason_codes=["clear_invalid_target"])
    if request.endpoint_impact != request.key:
        raise Rejected(["endpoint_impact must name the FortiADC clear target"],
                       reason_codes=["endpoint_impact_required"])
    return CounterAction(request.table, request.key)


def valid_commands(action, before, firmware, commands):
    if action.table == ARP and isinstance(before, dict) and before.keys() == {"entries"}:
        # Older records used an interface flush and did not store protected rows.
        return commands == [f"diagnose netlink neighbor flush {action.key}"]
    try:
        return bool(commands) and commands == action.commands(before, firmware)
    except (KeyError, TypeError, ValueError):
        return False


# Capture cumulative events only. Percentages, latency and cache occupancy are instantaneous or derived.
HANDSHAKE = (
    r"# of succeeded HANDSHAKEs: (\d+), average latency \d+\(us\)",
    r"# of failed HANDSHAKEs: (\d+)\(\s*\d+%\)",
    r"# of SSL init: (\d+), # of failed SSL init: (\d+), # of SSL close: (\d+), # of SSL free: (\d+)",
    r"# of hw failure: (\d+)",
    *(rf"{stage}: # of hw req: (\d+), # of hw done: (\d+)" for stage in ("handshake", "read", "write")),
    *(pattern for direction in ("read", "write") for pattern in (
        rf"# of {direction} errors happened: (\d+)\(\s*\d+%\)",
        *(rf"# of processed SSL {direction.upper()} record with size {bound} is (\d+)\(\s*\d+%\)"
          for bound in ("less than 1000", "less than 2000", "less than 3000", "less than 4000", "NO less than 4000")),
    )),
    *(rf"# of {origin} initiated renegotiates {outcome}: (\d+)"
      for origin in ("ADC", "PEER") for outcome in ("success", "fail")),
)
SESSION = (
    "Session ID based cache stats:",
    r"Total SSL session cache lookups: (\d+)",
    r"SSL session cache hit count: (\d+)",
    r"SSL session cache miss count: (\d+)",
    r"Session reuse stats \(including Ticket based reuse\):",
    r"Total SSL session reuse lookups: (\d+)",
    r"SSL session reuse success count: (\d+)",
    r"SSL session reuse timeout count: (\d+)",
)
SESSION_CACHE_OCCUPANCY = re.compile(r"(?:Current )?SSL session cache entries: \d+")
SESSION_REUSE_RATE = re.compile(r"SSL Session reuse success rate: \d+\.\d+%")


def _values(lines, patterns):
    if len(lines) != len(patterns):
        raise ValueError("incomplete FortiADC counter group")
    result = []
    for line, pattern in zip(lines, patterns):
        match = re.fullmatch(pattern, line)
        if match is None:
            raise ValueError("unrecognized FortiADC counter line")
        result.extend(int(value) for value in match.groups())
    return result


def _tls(lines, table):
    if table == "tls-session-counters":
        counts = [line for line in lines if not (SESSION_CACHE_OCCUPANCY.fullmatch(line)
                                                  or SESSION_REUSE_RATE.fullmatch(line))]
        return {"client": _values(counts, SESSION)}
    counters = {}
    stride = len(HANDSHAKE) + 1
    for start in range(0, len(lines), stride):
        heading = lines[start]
        if start == 0 and heading == "VS client-side SSL statistics:":
            name = "client"
        elif start and (match := re.fullmatch(r"VS server-side SSL statistics for server with id (\d+):", heading)):
            name = "server-" + match[1]
        else:
            raise ValueError("unrecognized FortiADC TLS statistics heading")
        if name in counters:
            raise ValueError("duplicate FortiADC TLS statistics heading")
        counters[name] = _values(lines[start + 1:start + stride], HANDSHAKE)
    if not counters:
        raise ValueError("missing FortiADC TLS statistics")
    return counters


def _arp(lines, interface):
    if not lines or lines[0].split() != ["Address", "Age(min)", "Hardware", "Addr", "Interface"]:
        raise ValueError("unrecognized FortiADC neighbor heading")
    entries = {}
    for row in lines[1:]:
        address, age, mac, port = row.split()
        address = str(IPv4Address(address))
        if (not re.fullmatch(r"\d+", age) or not MAC.fullmatch(mac)
                or (port, address) in entries):
            raise ValueError("unrecognized FortiADC neighbor row")
        entries[port, address] = mac.lower()
    return sorted([address, mac] for (port, address), mac in entries.items() if port == interface)


def observe(read, action, protected):
    from netops_core.api import AccessError, AuditSessionLost

    try:
        lines = fortiadc.clear_body(read(action.listing), action.listing)
        if action.table == ARP:
            entries, protected_entries = [], []
            for entry in _arp(lines, action.key):
                group = protected_entries if protected.intersection(entry) else entries
                group.append(entry)
            return {"entries": entries, "protected_entries": protected_entries}
        return {"counters": _tls(lines, action.table)}
    except AuditSessionLost:
        raise
    except (AccessError, OSError, ValueError) as exc:
        if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower():
            raise Rejected(["FortiADC operational read timed out"], reason_codes=["fortiadc_action_read_timeout"]) from None
        raise Rejected(["FortiADC operational state could not be read"],
                       reason_codes=["clear_readback_unreadable"]) from None


def _protected_ips(protected):
    for name in protected:
        try:
            address = ip_address(name)
        except ValueError:
            continue
        if isinstance(address, IPv4Address):
            yield address


def check_scope(read, access, device, action, snapshot, protected):
    if device.protected_device:
        raise Rejected(["FortiADC is protected against operational clears"], reason_codes=["clear_protected_target"])
    if action.table == ARP:
        command = "show system interface"
        interfaces = fortiadc_plan.parse_listing(fortiadc_plan.listing(read(command), command)).blocks["system interface"]
        if action.key not in interfaces:
            raise Rejected(["the FortiADC interface does not exist"], reason_codes=["clear_invalid_target"])
        try:
            networks = management._networks(interfaces)
        except Rejected:
            raise Rejected(["FortiADC interface addresses could not be verified"],
                           reason_codes=["clear_scope_unverified"]) from None
        guarded = management._management_paths(access, device, networks)
        if action.key in guarded or action.key.casefold() in protected:
            raise Rejected(["the ARP target is a protected or management interface"],
                           reason_codes=["clear_protected_target"])
        if snapshot.firmware not in ARP_DELETE_FIRMWARE and (
                any(MAC.fullmatch(name) for name in protected) or next(_protected_ips(protected), None) is not None):
            raise Rejected(["the interface-wide ARP flush may include a protected entry"],
                           reason_codes=["clear_protected_target"])
    elif action.key.casefold() in protected:
        raise Rejected(["the virtual server is protected"], reason_codes=["clear_protected_target"])
    elif action.key not in snapshot.virtual_servers():
        raise Rejected(["the FortiADC virtual server does not exist"], reason_codes=["clear_invalid_target"])


def prediction(action, before):
    if action.table == ARP:
        if before["entries"]:
            return {"entries": [], "protected_entries": before["protected_entries"]}
    else:
        require_active_counters(before)
        return {"counters": {name: [0] * len(group) for name, group in before["counters"].items()}}
    raise Rejected(["the FortiADC interface has no IPv4 neighbor entry to clear"], reason_codes=["clear_no_entry"])


def require_active_counters(observed):
    if not any(map(any, observed["counters"].values())):
        raise Rejected(["the selected FortiADC TLS counters are already zero"], reason_codes=["clear_no_entry"])


def reset_observed(before, after):
    previous, current = before["counters"], after["counters"]
    if previous.keys() != current.keys() or any(len(group) != len(current[name]) for name, group in previous.items()):
        return False
    active = {name: group for name, group in previous.items() if any(group)}
    return bool(active) and all(any(new < old for old, new in zip(group, current[name]))
                                for name, group in active.items())


def arp_protected_rows(observed):
    return set(map(tuple, observed["protected_entries"]))


def arp_clear_observed(before, after, required_protected):
    previous_ips = {address for address, _ in before["entries"]}
    current_ips = {address for address, _ in after["entries"] + after["protected_entries"]}
    return previous_ips.isdisjoint(current_ips) and required_protected <= arp_protected_rows(after)
