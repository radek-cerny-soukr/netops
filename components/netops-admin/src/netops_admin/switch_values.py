"""VLAN and route conversions shared by the Cisco and EOS planning code. The Admin host supplies them to the plugins."""
from __future__ import annotations

import ipaddress
import re

from netops_admin.errors import Rejected, VALUE_INVALID

VRF_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")


def vlan_numbers(value):
    if isinstance(value, set):
        return set(value)
    if str(value).lower() == "all":
        return set(range(1, 4095))
    if str(value).lower() == "none":
        return set()
    found = set()
    for part in str(value).split(","):
        if not re.fullmatch(r"[0-9]{1,4}(?:-[0-9]{1,4})?", part):
            raise Rejected(["allowed-vlans must be all, none or comma separated VLAN numbers/ranges"],
                           reason_codes=[VALUE_INVALID])
        ends = [int(word) for word in part.split("-")]
        lo, hi = ends[0], ends[-1]
        if not 1 <= lo <= hi <= 4094:
            raise Rejected(["VLAN ranges must lie in 1..4094"], reason_codes=[VALUE_INVALID])
        found.update(range(lo, hi + 1))
    return found


def vlan_text(numbers):
    numbers = sorted(numbers)
    if not numbers:
        return "none"
    if numbers == list(range(1, 4095)):
        return "all"
    groups, start, last = [], numbers[0], numbers[0]
    for value in numbers[1:] + [None]:
        if value is not None and value == last + 1:
            last = value
            continue
        groups.append(str(start) if start == last else "%d-%d" % (start, last))
        start = last = value
    return ",".join(groups)


def route_key(key: str) -> tuple:
    """(VRF or None, network) of a static-route key: [vrf:<name>:]<network>/<length> in the canonical form."""
    vrf, text = None, key
    if key.startswith("vrf:"):
        parts = key.split(":", 2)
        if len(parts) != 3 or not VRF_NAME.fullmatch(parts[1]):
            raise Rejected(["route key must be [vrf:<name>:]<network>/<length>"], reason_codes=[VALUE_INVALID])
        vrf, text = parts[1], parts[2]
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError:
        raise Rejected(["route key must be [vrf:<name>:]<network>/<length> without host bits"],
                       reason_codes=[VALUE_INVALID]) from None
    if route_name(vrf, network) != key:
        raise Rejected(["route key must be written as %s" % route_name(vrf, network)], reason_codes=[VALUE_INVALID])
    return vrf, network


def route_name(vrf, network) -> str:
    return ("vrf:%s:" % vrf if vrf else "") + str(network)
