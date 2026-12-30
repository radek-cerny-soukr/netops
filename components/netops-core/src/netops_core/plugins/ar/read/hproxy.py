"""EOS contributions to the read policy and the proxy's independent slot checks."""

import re

from . import family_eos_policy as _policy, family_eos_proxy as _proxy
from .family_eos_slots import _EOS_ETHERNET, _EOS_INTERFACE, _EOS_PHYSICAL, _EOS_PHYSICAL_OR_PC

_ROLE_PATTERNS = {
    "eos_interface": re.compile(_EOS_INTERFACE),
    "eos_physical_interface": re.compile(_EOS_PHYSICAL),
    "eos_lldp_interface": re.compile(_EOS_PHYSICAL),
    "eos_lacp_interface": re.compile(_EOS_ETHERNET),
    "eos_stp_interface": re.compile(_EOS_PHYSICAL_OR_PC),
    "eos_switchport_interface": re.compile(_EOS_PHYSICAL_OR_PC),
    "eos_ospf_interface": re.compile(_EOS_INTERFACE),
}
_TOKEN_PATTERNS = _ROLE_PATTERNS
_DNS_NAME_KINDS = _policy.DNS_NAME_KINDS
_DNS_NAME_PLATFORMS = _policy.DNS_NAME_PLATFORMS
_SLOT_RULES = _DNS_NAME_KINDS
_LOG_WINDOW_LIMITS = _policy.LOG_WINDOW_LIMITS
_LOG_RANGE_QUERIES = _policy.LOG_RANGE_QUERIES
LOG_WINDOW_KINDS = frozenset({"eos_log_minutes"})

_DNS_INVENTORY = {"eos_dns_name": "diagnostic_names"}
_LOG_INVENTORY = {"eos_log_minutes": None}
_KIND_INVENTORY = {
    kind: "interfaces"
    for kind in _TOKEN_PATTERNS
    if kind.startswith("eos_")
}
_NETWORK_LOG_COMMANDS = {
    "arista_eos": frozenset({
        "show logging 200",
        # eos health: only typed slots (bounded minutes, calendar date/time, severity keyword) reach the device.
        "show logging last {minutes} minutes threshold {severity}",
        "show logging time-range {begin_date} {begin_time} {end_date} {end_time} threshold {severity}",
    }),
}

_validate_slot = _policy.refuse_reserved
reviewed_command = _policy.reviewed_command


def _validate_query_command(platform, command):
    from .query_catalog.arista import LOGGING_STATUS_COMMAND

    return _policy.fixed_command(platform, command, logging_status_command=LOGGING_STATUS_COMMAND)


def _validate_query_catalogs(platform, name, query):
    from .query_catalog.arista import LOG_WINDOW_QUERIES

    return _policy.log_interface_filter(platform, name, query, log_window_queries=LOG_WINDOW_QUERIES)


_CONFIG_PLATFORMS = _proxy.CONFIG_PLATFORMS
_config_branch = _proxy.config_adapter
_CONFIG_FAMILIES = ((_CONFIG_PLATFORMS, _config_branch),)
_STARTUP_DIFF_READS = _proxy.STARTUP_DIFF_READS
_config_diff_mode = tuple(_STARTUP_DIFF_READS)
_role_rate_cost = _STARTUP_DIFF_READS
_TRIAGE_PORT_KINDS = _proxy.TRIAGE_PORT_KINDS
_TRIAGE_PORT_PROFILES = _proxy.TRIAGE_PORT_PROFILES
_TRIAGE_PORT = _proxy.TRIAGE_PORT
check_triage_domain = _proxy.check_triage_domain


def command_cap(tool: str, platform: str) -> int | None:
    """Full EOS topology plan including identity checks."""
    return 17 if tool == "topology" and platform == "arista_eos" else None


def _validate_role_arguments(table, interface, normalized):
    from .eos_ports import FIELDS as EOS_TABLES
    # EOS tables, device-side EOS MAC selection and EOS IPv6 neighbors use the EOS rules; the engine
    # repeats the check for the target's real platform.
    eos = (table in EOS_TABLES or table == 'mac_entry' and interface is not None
           or table == 'neighbor_l3' and normalized.get('address_family') is not None and normalized.get('vrf') is None)
    return eos


def secondary_vlan_query(profile):
    from .hport import CAMPUS

    return "interfaces" if profile in CAMPUS else None


def guess_platform(table, interface, normalized):
    return "arista_eos" if _validate_role_arguments(table, interface, normalized) else None


def _authorize(profile, table, query, args, section):
    from .eos_ports import mac_queries

    _proxy.authorize_mac_table(profile, table, query, args, section, mac_queries=mac_queries)
