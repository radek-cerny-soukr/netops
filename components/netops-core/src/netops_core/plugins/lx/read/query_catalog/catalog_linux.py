"""Curated Linux phase-1 diagnostic queries."""

from __future__ import annotations

from netops_core.read.query import INTERFACE, NO_SLOTS, Query, SERVICE

from ..read_policy_linux import SYSTEM_SUPPORT_TEMPLATE
from .catalog_overview_linux import QUERIES as OVERVIEW_QUERIES


class _LinuxQueries(dict[str, Query]):
    """Adapt the engine's internal identity key without adding a public query.

    The identity reader indexes ['version']. Enrollment and query rendering use
    membership/get/iteration, which retain only the existing catalogue names.
    """

    def __missing__(self, key):
        if key == 'version':
            return self['kernel']
        raise KeyError(key)


# The identity reader has an implicit key. The fixed overview read is
# authorized separately from the proxy's general query list.
RESERVED = {"linux": frozenset({"version"})}
WRAPPERS = {"linux": _LinuxQueries}
PROXY_EXCLUDED = frozenset({("linux", "overview_link_statistics")})


# high_volume is a scheduling advisory. Global interface, route, socket,
# service, neighbor, FDB, and recent-log collections can require continuation;
# single-object status and inventory-bound queries deliberately remain False.
QUERIES: dict[str, Query] = _LinuxQueries({
    "hostname": Query("hostname", NO_SLOTS, "Show the system hostname.", visibility="facts"),
    "kernel": Query("uname -a", NO_SLOTS, "Show kernel and architecture details.", visibility="facts"),
    "uptime": Query("uptime", NO_SLOTS, "Show uptime and load averages.", visibility="facts"),
    "filesystems": Query("df -h", NO_SLOTS, "Show mounted filesystem usage.", visibility="opaque"),
    "memory": Query("free -m", NO_SLOTS, "Show memory usage in MiB.", visibility="facts"),
    "links": Query("ip -brief link", NO_SLOTS, "Summarize network link state.", high_volume=True, visibility="facts"),
    "overview_link_statistics": OVERVIEW_QUERIES["overview_link_statistics"],
    "addresses": Query("ip -brief address", NO_SLOTS, "Summarize interface addresses.", high_volume=True, visibility="facts"),
    "routes": Query(
        "ip route show", NO_SLOTS, "Show the IPv4 routing table.", high_volume=True, visibility="facts",
    ),
    "sockets": Query(
        "ss -lntup", NO_SLOTS, "Show listening TCP and UDP sockets.", high_volume=True, visibility="opaque",
    ),
    "running_services": Query(
        "systemctl --no-pager --state=running --type=service",
        NO_SLOTS,
        "Show running systemd services.",
        high_volume=True, visibility="opaque",
    ),
    "interface_addresses": Query(
        "ip -brief address show dev {interface}",
        INTERFACE,
        "Show addresses on one enrolled interface.", visibility="opaque",
    ),
    "interface_link": Query(
        "ip -details link show dev {interface}",
        INTERFACE,
        "Show detailed state for one enrolled interface.", visibility="facts",
    ),
    "service_status": Query(
        "systemctl --no-pager --full status {service}",
        SERVICE,
        "Show status for one enrolled systemd service.", visibility="opaque",
    ),
    "service_logs_recent": Query(
        "journalctl --no-pager -u {service} --since -1h",
        SERVICE,
        "Show the last hour of logs for one enrolled service.",
        high_volume=True, visibility="log",
    ),
    "neighbors": Query(
        "ip neigh show", NO_SLOTS, "Show the IP neighbor table.", high_volume=True, visibility="facts",
    ),
    # Debian, Ubuntu, Raspberry Pi OS and Proxmox VE have bridge only in /usr/sbin, which is outside the PATH of an
    # account on Debian (a bare name exits 127); Fedora links /usr/sbin to bin, so the path is valid there too.
    "bridge_fdb": Query(
        "/usr/sbin/bridge fdb show", NO_SLOTS, "Show the bridge forwarding database.", high_volume=True,
        visibility="facts",
    ),
    "system_support": Query(
        SYSTEM_SUPPORT_TEMPLATE, NO_SLOTS,
        "Show the operating system, its exact version, the network manager and the Admin operations with live evidence "
        "on them. The state tested applies only to the operations listed in tested_operations; admin doctor gives the "
        "complete overview.",
        visibility="facts",
    ),
})
