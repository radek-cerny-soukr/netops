"""Fortinet tools of the proxy: names, argument schemas and hints that the common contract does not know.

The role composes them with the common tools through `netops_core.read.proxy_contract.compose_tools`. The option
validators of these tools (FortiOS diagnostics, Wi-Fi and policy reads) are a later point of the proxy contract; here are the names,
the schemas, the hints and the reserved reads.
"""
from __future__ import annotations

from netops_core.read.proxy_contract import ToolFamily
from netops_core import tools

TRIAGE_SLB_REQUIRED_QUERIES = ("slb_vs_stat", "slb_load", "system_performance")
TRIAGE_FLOW_READS = 5
TRIAGE_VPN_READS = tools.TRIAGE_READS["triage_vpn"]
TRIAGE_SLB_RATE_COST = tools.TRIAGE_READS["triage_slb"]

WIFI_REST_TOOLS = frozenset({"wifi_clients", "wifi_aps_live", "wifi_rogue", "fortiswitch_overview", "firewall_policy_hits"})
_TOOLS = frozenset({"schema_read", "fortios_diagnostics", "triage_vpn", "triage_slb", "triage_flow"})

FAMILY = ToolFamily(
    ssh_tools=_TOOLS,
    wifi_rest_tools=WIFI_REST_TOOLS,
    triage_reads={"triage_flow": TRIAGE_FLOW_READS},
    long_tools=frozenset({"triage_slb", "triage_vpn", "triage_flow"}),
    device_tools=_TOOLS | WIFI_REST_TOOLS,
    schemas={
        "triage_flow": (frozenset({"target", "src", "dst", "port", "proto"}), frozenset({"source_port", "interface"})),
        "triage_vpn": (frozenset({"target", "tunnel"}), frozenset()),
        "wifi_clients": (frozenset({"target"}), frozenset({"ssid", "ap", "mac", "name", "limit", "offset", "max_bytes"})),
        "wifi_aps_live": (frozenset({"target"}), frozenset({"summary", "limit", "offset", "max_bytes"})),
        "fortiswitch_overview": (frozenset({"target"}), frozenset()),
        "firewall_policy_hits": (frozenset({"target"}), frozenset({"unused_only", "limit", "offset", "max_bytes"})),
        "wifi_rogue": (frozenset({"target"}), frozenset({"limit", "min_signal", "offset", "max_bytes", "mac", "ap", "full"})),
        "fortios_diagnostics": (
            frozenset({"target", "recipe", "address", "interface"}),
            frozenset({"count", "timeout", "max_bytes", "vdom", "health_check", "source_address", "source_port",
                       "destination_port", "protocol", "since", "until", "start_line", "log_category", "log_subtype",
                       "log_action", "policy_id", "sniffer_filter", "real_server"}),
        ),
        "triage_slb": (frozenset({"target", "virtual_server"}), frozenset({"vdom"})),
        "schema_read": (frozenset({"target", "path"}), frozenset({"view", "vdom", "owners", "offset", "max_bytes",
                                                                   "content_sha256"})),
    },
    options={"switch_read": frozenset({"managed_switch"}), "history_capture": frozenset({"managed_switches"})},
    hints={
        "managed_switch": "managed_switch is an enrolled FortiSwitch serial: S followed by 11 to 15 upper-case letters or digits",
        "managed_switches": ("managed_switches accepts 0 to 16 distinct enrolled FortiSwitch serials. "
                             "Use [] for local units on all selected targets."),
    },
)
