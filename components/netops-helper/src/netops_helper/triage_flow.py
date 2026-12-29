from __future__ import annotations

import ipaddress

from .triage_health import _hdiag, Unparsed  # noqa: F401  (the refusal of the reads that this module parses)

PROTOCOLS = {"tcp": 6, "udp": 17, "icmp": 1}


def _fortios():
    """The flow rules of the Fortinet plugin, loaded on first use."""
    from . import plugin_host
    return plugin_host.family_layer("fortinet", "read.flow_parsers")


def validate(src, dst, port, proto, source_port=None):
    """Return the checked flow, or the reason that the tool does not handle it; never touches a device."""
    if not isinstance(src, str) or not isinstance(dst, str):
        raise ValueError("src and dst must be IP address literals")
    versions = set()
    for value in (src, dst):
        if "%" in value:
            raise ValueError("src and dst must be canonical IP address literals without a zone")
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise ValueError("src and dst must be canonical IP address literals") from None
        if str(address) != value:
            raise ValueError("src and dst must be canonical IP address literals")
        if (address.is_multicast or address.is_unspecified or address.is_loopback
                or (address.version == 4 and int(address) == 4294967295)):
            raise ValueError("src and dst must be unicast, non-loopback addresses")
        versions.add(address.version)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("port must be an integer from 1 to 65535")
    if not isinstance(proto, str) or proto not in PROTOCOLS:
        raise ValueError("proto must be tcp, udp or icmp")
    if source_port is not None and (type(source_port) is not int or not 1 <= source_port <= 65535):
        raise ValueError("source_port must be omitted, null or an integer from 1 to 65535")
    if source_port is not None and proto == "icmp":
        raise ValueError("source_port does not apply to icmp")
    if versions != {4}:
        return {"unsupported": "ipv6_not_supported"}
    return {"src": src, "dst": dst, "port": port, "proto": proto, "source_port": source_port}


def run(read, clock, flow, alias, read_sessions=None, *, policy_route_evidence=False, policy_route_match=False):
    from . import plugin_host, triage_routing
    return _fortios().run(read, clock, flow, alias, read_sessions, policy_route_evidence=policy_route_evidence,
                          policy_route_match=policy_route_match, plugin_host=plugin_host, routing=triage_routing)


_DIAGNOSTICS = {
    "NXOS_PATH_REQUIRED", "nxos_path_plan", "_nxos_fib", "nxos_path_run", "_cisco_ingress_vrf", "_cisco_cef",
    "_cisco_ingress_acl", "_cisco_policy_maps", "_cisco_route_map", "_cisco_acl_evidence", "run_cisco_flow",
}


def __getattr__(name):
    if name in _DIAGNOSTICS:
        return getattr(_hdiag(), "triage_flow__" + name)
    raise AttributeError(name)
