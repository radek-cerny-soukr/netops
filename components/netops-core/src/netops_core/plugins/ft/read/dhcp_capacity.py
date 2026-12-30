"""Per-range DHCP capacity in one verified FortiOS VDOM. Only counts leave the join."""

from bisect import bisect_left, bisect_right
from calendar import monthrange
from collections import defaultdict
from datetime import datetime
from ipaddress import IPv4Address

from ..plan.fortios import CLOCK_LINE
from . import clients, dhcp_fortinet, fortios_monitoring

_WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def _local_time(value):
    """Validate a FortiOS clock or lease timestamp independently of the Helper's locale."""
    weekday, month, day, clock, year = value.split()
    if month not in _MONTHS or weekday not in _WEEKDAYS:
        return None
    year, month, day = int(year), _MONTHS.index(month) + 1, int(day)
    hour, minute, second = map(int, clock.split(":"))
    if not year or not 1 <= day <= monthrange(year, month)[1] or hour > 23 or minute > 59 or second > 59:
        return None
    return datetime(year, month, day, hour, minute, second)


def device_time(status):
    """Accept repeated clock lines only if every one gives the same readable local time."""
    sample = None
    for line in status.splitlines():
        if not line.lstrip().startswith("System time:"):
            continue
        match = CLOCK_LINE.fullmatch(line)
        if not match:
            return None
        value = _local_time(match[1])
        if value is None or _WEEKDAYS[value.weekday()] != match[1][:3]:
            return None
        if sample is not None and value != sample:
            return None
        sample = value
    return sample


def _bounds(row):
    return int(IPv4Address(row["start_ip"])), int(IPv4Address(row["end_ip"]))


def _union(intervals):
    """Inclusive interval union with cumulative counts. Never materialize the addresses of a pool."""
    spans = []
    total = 0
    for start, end in sorted(intervals):
        if end < start:
            continue  # The caller already marked this capture incomplete.
        if spans and start <= spans[-1][1] + 1:
            start, previous, total = spans.pop()
            end = max(end, previous)
        spans.append((start, end, total))
        total += end - start + 1

    def before(ip):
        index = bisect_left(spans, (ip,))
        if not index:
            return 0
        start, end, prior = spans[index - 1]
        return prior + min(ip, end + 1) - start

    return lambda low, high: before(high + 1) - before(low)


def _overlaps(ranges):
    ambiguous = set()
    furthest, owner = -1, None
    for start, end, key in sorted(ranges):
        if start <= furthest:
            ambiguous.update((owner, key))
        if end > furthest:
            furthest, owner = end, key
    return ambiguous


def _counts(server, leases, rules, vdom, complete, ambiguous):
    excluded = [_bounds(item) for item in server["exclude_ranges"]]
    exclude_count = _union(excluded)
    reserved = rules["reserved"]
    occupied = _union(excluded + [(ip, ip) for ip in leases | reserved])
    addresses = {name: sorted(values) for name, values in (
        ("active_leases", leases), ("active_reservations", leases & reserved),
        ("reserved", reserved), ("assign", rules["assign"]), ("block", rules["block"]))}
    unaddressed = {name: server[name] for name in ("server_assign", "server_block") if name in server}
    for pool in server["ip_ranges"]:
        low, high = _bounds(pool)
        row = dict(vdom=vdom, server_id=server["server_id"], interface=server["interface"],
                   server_status=server["status"], range_id=pool["id"],
                   start_ip=pool["start_ip"], end_ip=pool["end_ip"], **unaddressed)
        if high < low:
            yield {**row, "status": "incomplete"}
            continue
        size = high - low + 1
        row.update(size=size, excluded=exclude_count(low, high))
        for name, ips in addresses.items():
            row[name] = bisect_right(ips, high) - bisect_left(ips, low)
        if not complete or (server["server_id"], pool["id"]) in ambiguous:
            row["status"] = "incomplete"
        elif server["status"] == "disable":
            row["status"] = "disabled"
        else:
            used = occupied(low, high)
            row.update(status="ok", free_dynamic=size - used, usage_percent=round(100 * used / size, 2))
        yield row


def _project(configuration, lease_text, vdom, now):
    """Join only within a single scope. Server IDs are unique in the configuration of a VDOM."""
    lines = [line.strip() for line in configuration.splitlines() if line.strip()]
    records, unknown = fortios_monitoring._dhcp_reservations(lines, [], capacity=True)
    parsed = clients.fortios_leases(lease_text, 0, len(lease_text.encode()), decode_lease=_decode)
    complete = not unknown and parsed["state"] != "incomplete"
    servers = {}
    rules = defaultdict(lambda: defaultdict(set))
    active = defaultdict(set)
    ranges = []
    for item in records:
        key = item["server_id"], item["interface"]
        if item["record"] == "server":
            if (not clients._LEASE_SECTION.fullmatch(item["interface"])
                    or fortios_monitoring._DHCP_MAC.fullmatch(item["interface"])):
                complete = False
                continue
            servers[key] = item
            for pool in item["ip_ranges"]:
                low, high = _bounds(pool)
                ranges.append((low, high, (item["server_id"], pool["id"])))
                if low > high:
                    complete = False
            for exclusion in item["exclude_ranges"]:
                low, high = _bounds(exclusion)
                if low > high:
                    complete = False
        elif key not in servers:
            continue
        elif item["ip"]:
            rules[key][item["action"]].add(int(IPv4Address(item["ip"])))
        else:
            # Rules without an address apply to clients of the server, not to any one range.
            action = "server_" + item["action"]
            servers[key][action] = servers[key].get(action, 0) + 1
    for lease in parsed["leases"]:
        key = lease["server_id"], lease["interface"]
        expires = _local_time(lease["expiry"])
        if expires is None:
            complete = False
        elif expires > now:
            if key not in servers:
                complete = False
            else:
                active[key].add(int(IPv4Address(lease["ip"])))
    ambiguous = _overlaps(ranges)
    rows = [row for key, server in servers.items()
            for row in _counts(server, active[key], rules[key], vdom, complete, ambiguous)]
    return rows, complete and not ambiguous


def _decode(section, match, width):
    return dhcp_fortinet._lease(section, match, width, _ipv4=fortios_monitoring._dhcp_ipv4)
