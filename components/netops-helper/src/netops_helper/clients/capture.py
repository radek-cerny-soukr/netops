"""Adapt authorized Helper reads to the normalized client snapshot kinds."""

from functools import cache

from .. import normalization, plugin_host


_EXOS_SCOPE = ("vlans", "vlan")


@cache
def lease_scopes():
    """The inventory category and the slot of the lease reads of each profile: the FortiOS one is the plugin's."""
    return {"fortinet": plugin_host.capability("clients.LEASE_SCOPE", "fortinet"), "exos": _EXOS_SCOPE}


def __getattr__(name):
    # The plugin is asked when the table is first used, not while a module of the role is being imported.
    if name == "LEASE_SCOPES":
        return lease_scopes()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def lease_selectors(profile, inventory, interface=None):
    """A selector narrows the enrolled list. Every concrete read is authorized by the plan."""
    category, slot = _EXOS_SCOPE if profile == "exos" else lease_scopes()[profile]
    return tuple({slot: name} for name in inventory.get(category, ()) if interface is None or name == interface)


def parse_leases(text, command):
    """The rows and the unparsed lines of a FortiOS lease list (the plugin's rules, with the lease decoder of the role)."""
    from ..switch_dhcp import _lease
    return plugin_host.plugin_call("clients.parse_leases", "fortinet",
                                   dict(text=text, command=command, decode_lease=_lease))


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
        return plugin_host.plugin_call("clients.cli_rows", "fortinet", dict(text=text, vdom_mode=result.get("vdom_mode")))
    parsed = plugin_host.ru_layer("read.wifi_parse_ruckus").parse_ruckus_clients(text)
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
