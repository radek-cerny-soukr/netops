"""FortiOS client snapshots and DHCP lease pages."""

import re
from collections.abc import Callable
from typing import Any

from . import fortigate_tables
from .query_catalog.fortinet import QUERIES

LEASE_SCOPE = ("interfaces", "interface")
LeaseDecoder = Callable[[str, re.Match[str], int], dict[str, Any] | None]

# FortiOS 7.6.8 uses 20-character cells. In 8.0.2 Hostname and VCI use 30.
_IPV4 = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"
_LEASE_SECTION = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@ /:-]{0,34}")
_LEASE_HEADER = re.compile(
    r"[ \t]+IP[ \t]+MAC-Address[ \t]+(Hostname {12}VCI {17}|Hostname {22}VCI {27})"
    r"SSID {16}AP {18}SERVER-ID {11}Expiry[ \t]*")
_LEASE_ROW = re.compile(r"[ \t]+(" + _IPV4 + r")[ \t]+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\t(.*)")


def fortios_leases(text: str, start: int, end: int, *, decode_lease: LeaseDecoder) -> dict[str, Any]:
    """Normalize the all-interface FortiOS lease list; a line of another shape makes the state incomplete.

    Only leases whose row starts inside [start, end) of the UTF-8 output (the ssh_read page) are returned; the
    counts cover the whole output. An empty output is a legitimate empty lease table, not an error.
    """
    section = None
    leading_widths: dict[str, int] = {}
    per_interface: dict[str, int] = {}
    leases: list[dict[str, Any]] = []
    unreadable = total = position = 0
    for raw in text.splitlines(keepends=True):
        line_start, position = position, position + len(raw.encode("utf-8"))
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        if not line[0].isspace():
            if _LEASE_SECTION.fullmatch(line.rstrip()):
                section = line.rstrip()
                per_interface.setdefault(section, 0)
            else:
                section = None
                unreadable += 1
            continue
        if section is not None and (header := _LEASE_HEADER.fullmatch(line)):
            leading_widths[section] = header[1].index("VCI")
            continue
        row = _LEASE_ROW.fullmatch(line)
        lease = decode_lease(section, row, leading_widths[section]) if row is not None and section in leading_widths else None
        if lease is None:
            unreadable += 1
            continue
        total += 1
        per_interface[section] += 1
        if start <= line_start < end:
            leases.append(lease)
    complete = not unreadable and per_interface.keys() <= leading_widths.keys()
    return {"state": "incomplete" if not complete else "ok" if total else "empty",
            "total_leases": total, "unreadable_lines": unreadable,
            "interfaces": [{"interface": name, "leases": count} for name, count in per_interface.items()],
            "leases": leases}


def parse_leases(text, command, *, decode_lease: LeaseDecoder):
    interface = (command or "").removeprefix(QUERIES["dhcp_leases"].command.removesuffix("{interface}"))
    parsed = fortios_leases(text, 0, len(text.encode()), decode_lease=decode_lease)
    if any(entry["interface"] != interface for entry in parsed["interfaces"]):
        return [], [{"line": 1, "text": "DHCP response contains an interface outside the read selector"}]
    missing = [{"line": 1, "text": "Unrecognized DHCP lease output"}] if parsed["state"] == "incomplete" else []
    rows = [{key: row[key] for key in ("interface", "ip", "mac", "hostname", "expiry")} for row in parsed["leases"]]
    return rows, missing


def cli_rows(text, vdom_mode):
    """Adapt a successful user_devices read after transport checks."""
    # The diagnostic's output scope in multi-VDOM has not been qualified.
    if vdom_mode != "disable":
        return {"ok": False, "status": "vdom_unverified", "records": []}
    parsed = fortigate_tables.user_devices(text, 0, len(text.encode()))
    return {"ok": parsed["state"] in ("ok", "empty"), "status": parsed["state"], "records": parsed["devices"]}


def snapshot_rows(kind, result, *, call, wifi_rows, failure):
    """Select the client projection after an audited CLI read."""
    if not result.get("ok"):
        return failure(result)
    text = result["text"]
    if kind == "user_devices":
        return call("clients.cli_rows", "fortinet", dict(text=text, vdom_mode=result.get("vdom_mode")))
    return wifi_rows(text)


def omit_local_mac(scope, reason, stored):
    """A FortiGate always reports its local MAC coverage, even without an enrolled software switch."""
    from .topology_fortinet import PLATFORMS

    return (scope.platform not in PLATFORMS and reason == "unsupported_platform"
            and "switch" not in scope.device_types and ("mac", None) not in stored)


def scope_gap(label):
    """Coverage of a planned Fortinet source in the client report."""
    if label["kind"] == "mac" and not label.get("managed_switch"):
        return "physical_ports_unmeasured"
    return None
