"""Arista EOS parts of the Helper engine: health, routing and management results and the port triage.

The host supplies the authorized reads and table callbacks at each use."""

from __future__ import annotations

import ipaddress
import re
from typing import Any


def _eos_health_routing_payload(query, output, parameters, capture_state, page, unreadable_logs, *,
                                eos_health_payload, eos_routing_payload):
    """eos health: EOS log window, health and routing summaries."""
    return (eos_health_payload(query, output, capture_state, page["offset"], page["offset"] + page["returned_bytes"],
                               parameters, unreadable_logs)
            or eos_routing_payload(query, output, parameters, capture_state))


def _eos_management_payload(query, output, parameters, *, eos_relay_counters):
    if query == "dhcp_relay_counters":
        return {"dhcp_relay_counters": eos_relay_counters(output)}
    if query != "dns_lookup":
        return {}
    name = parameters["name"]
    if output.strip() in {f"{program}: {name}: {error}" for program in ("ping", "ping6")
                          for error in ("Name or service not known", "Temporary failure in name resolution")}:
        return {"dns_lookup": {"name": name, "resolved": False, "address": None}}
    match = re.search(r"(?m)^PING [^\s(]+[ \t]*\(([0-9a-fA-F:.]+)\)", output)
    try:
        address = str(ipaddress.ip_address(match[1])) if match else None
    except ValueError:
        address = None
    return {"dns_lookup": {"name": name, "resolved": True if address else None, "address": address}}


def _triage_port_eos(auth, interface: str, domain: str, *, ssh_read_state, request, parse, record_table,
                     switch_read, ssh_read, run_eos) -> dict[str, Any]:
    if domain != 's0':
        raise ValueError('domain applies only to Switch Engine triage_port')
    # Validate the selector and inventory before the first transport call.
    ssh_read_state(auth, auth.ssh_platform, 'stp_interface_detail', {'interface': interface})

    def read_table(table):
        query = request(auth.ssh_platform, table, interface=interface)[0]
        if query not in auth.enabled_queries:
            return parse(auth.ssh_platform, table, query, '', status='permission_denied')
        return record_table(
            auth.ssh_platform, switch_read(auth, table, interface=interface, limit=500, max_bytes=48000))

    def read_raw(query, params):
        if query not in auth.enabled_queries:
            return {'ok': False, 'status': 'permission_denied', 'query': query}
        return ssh_read(auth, auth.ssh_platform, query, params, 0, 16000)

    return {'target': auth.alias, 'platform': auth.ssh_platform, **run_eos(interface, read_table, read_raw)}
