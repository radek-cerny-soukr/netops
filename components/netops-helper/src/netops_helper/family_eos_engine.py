"""Arista EOS parts of the Helper engine: health, routing and management results and the port triage.

The names of the engine are read through `_engine` at each use. Only engine.py imports this module."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from . import engine as _engine
from . import derived_visibility
from .auth import TargetAuth
from .switch_dhcp import eos_relay_counters


def _eos_health_routing_payload(query, output, parameters, capture_state, page, unreadable_logs):
    """eos health: EOS log window, health and routing summaries."""
    from .triage_health import eos_health_payload
    from .triage_routing import eos_routing_payload
    return (eos_health_payload(query, output, capture_state, page["offset"], page["offset"] + page["returned_bytes"],
                               parameters, unreadable_logs)
            or eos_routing_payload(query, output, parameters, capture_state))


def _eos_management_payload(query, output, parameters):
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


def _triage_port_eos(auth: TargetAuth, interface: str, domain: str) -> dict[str, Any]:
    from . import tables, triage_port as triage
    if domain != 's0':
        raise ValueError('domain applies only to Switch Engine triage_port')
    # Validate the selector and inventory before the first transport call.
    _engine._ssh_read_state(auth, auth.ssh_platform, 'stp_interface_detail', {'interface': interface})

    def read_table(table):
        query = tables.request(auth.ssh_platform, table, interface=interface)[0]
        if query not in auth.enabled_queries:
            return tables.parse(auth.ssh_platform, table, query, '', status='permission_denied')
        return derived_visibility.record_table(
            auth.ssh_platform, _engine.switch_read(auth, table, interface=interface, limit=500, max_bytes=48000))

    def read_raw(query, params):
        if query not in auth.enabled_queries:
            return {'ok': False, 'status': 'permission_denied', 'query': query}
        return _engine.ssh_read(auth, auth.ssh_platform, query, params, 0, 16000)

    return {'target': auth.alias, 'platform': auth.ssh_platform, **triage.run_eos(interface, read_table, read_raw)}
