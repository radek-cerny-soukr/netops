"""Adapt authorized Helper reads to the normalized client snapshot kinds."""

from .. import fortigate_tables, normalization, switch_dhcp, wifi_parse

LEASE_SCOPES = {"fortinet": ("interfaces", "interface"), "extreme_exos": ("vlans", "vlan")}


def lease_selectors(profile, inventory, interface=None):
    """A selector narrows the enrolled list. Every concrete read is authorized by the plan."""
    category, slot = LEASE_SCOPES[profile]
    return tuple({slot: name} for name in inventory.get(category, ()) if interface is None or name == interface)


def parse_leases(text, command):
    interface = (command or "").removeprefix("execute dhcp lease-list ")
    parsed = switch_dhcp.fortios_leases(text, 0, len(text.encode()))
    if any(entry["interface"] != interface for entry in parsed["interfaces"]):
        return [], [{"line": 1, "text": "DHCP response contains an interface outside the read selector"}]
    missing = [{"line": 1, "text": "Unrecognized DHCP lease output"}] if parsed["state"] == "incomplete" else []
    rows = [{key: row[key] for key in ("interface", "ip", "mac", "hostname", "expiry")} for row in parsed["leases"]]
    return rows, missing


def read_leases(auth, interface, read):
    profile = auth.ssh_platform
    results = [read(selector) for selector in lease_selectors(profile, auth.read_inventory, interface)]
    rows = [row for result in results for row in result["records"]]
    # A refused interface makes the aggregate incomplete, even if other interfaces supplied rows.
    complete = bool(results) and all(result["status"] in ("ok", "empty") for result in results)
    status = ("ok" if rows else "empty") if complete else "incomplete"
    return {**normalization.response_envelope(profile, status,
                [source for result in results for source in result["sources"]]),
            "table": "dhcp_binding", "ok": complete, "records": rows, "unparsed": [],
            "coverage": {"complete": complete, "parsed_records": len(rows), "unparsed_lines": 0, "missing_fields": []}}


def cli_rows(kind, result):
    """Parse after the shared audited transport and scope verification."""
    if not result.get("ok"):
        return {**result, "status": result.get("error_code") or result.get("reason") or result.get("status") or "failed"}
    text = result["text"]
    if kind == "user_devices":
        # The diagnostic's output scope in multi-VDOM has not been qualified.
        if result.get("vdom_mode") != "disable":
            return {"ok": False, "status": "vdom_unverified", "records": []}
        parsed = fortigate_tables.user_devices(text, 0, len(text.encode()))
        return {"ok": parsed["state"] in ("ok", "empty"), "status": parsed["state"], "records": parsed["devices"]}
    parsed = wifi_parse.parse_ruckus_clients(text)
    rows = [{**row, "ap": row["ap_mac"], "ssid": row["wlan"]} for row in parsed["records"]]
    complete = not parsed["incomplete"] and not parsed["unparsed_count"]
    status = ("ok" if rows else "empty") if complete else "incomplete"
    return {"ok": complete, "status": status, "records": rows}


def rest_rows(result):
    if not result.get("ok"):
        return {**result, "status": result.get("error_code") or "rest_unavailable"}
    rows = result["records"]
    if result.get("identity_missing") or result.get("unparsed_rows"):
        return {**result, "ok": False, "status": "incomplete"}
    return {**result, "status": "ok" if rows else "empty"}
