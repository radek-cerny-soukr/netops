"""Junos contributions to the read policy and the proxy's independent slot checks."""

import re

from netops_core.read.query import LITERAL

from . import family_junos_policy as _policy, family_junos_proxy as _proxy
from .family_junos_slots import _JUNOS_INTERFACE, _JUNOS_LACP, _JUNOS_LINE, _JUNOS_LOGICAL

_VLAN_PATTERNS = {
    "junos_vlan_name": re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}"),
}
_ROLE_PATTERNS = {
    "junos_interface": re.compile(_JUNOS_INTERFACE),
    "junos_physical_interface": re.compile(_JUNOS_LINE),
    "junos_logical_interface": re.compile(_JUNOS_LOGICAL),
    "junos_filter_interface": re.compile(_JUNOS_LOGICAL),
    "junos_firewall_filter": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,63}"),
    "junos_security_zone": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,62}"),
    "junos_lacp_interface": re.compile(_JUNOS_LACP),
}
_TOKEN_PATTERNS = _ROLE_PATTERNS
_DNS_NAME_KINDS = _policy.DNS_NAME_KINDS
_DNS_NAME_PLATFORMS = _policy.DNS_NAME_PLATFORMS
_SLOT_RULES = _DNS_NAME_KINDS
PLAIN_TEMPLATE_KINDS = frozenset({"junos_log_time", "junos_log_severity"})

_DNS_INVENTORY = {"junos_dns_name": "diagnostic_names"}
_LOG_INVENTORY = {"junos_log_time": LITERAL, "junos_log_severity": LITERAL}
_VLAN_INVENTORY = {"junos_vlan_name": "vlans"}
_KIND_INVENTORY = {
    **{
        kind: "interfaces"
        for kind in _TOKEN_PATTERNS
        if kind in {
            "junos_interface", "junos_physical_interface", "junos_logical_interface",
            "junos_filter_interface", "junos_lacp_interface",
        }
    },
    "junos_firewall_filter": "firewall_filters",
    "junos_security_zone": "security_zones",
}
_INVENTORY_KINDS = {
    "firewall_filters": "junos_firewall_filter",
    "security_zones": "junos_security_zone",
}

_validate_slot = _policy.validate_slot
refuse_reserved = _policy.refuse_reserved
_validate_query_command = _policy.inspected_command
reviewed_command = _policy.reviewed_command
_validate_query_catalogs = _policy.required_log_filters
render_read_query = _policy.render
_render_slots = _policy.rendered_slot

_refused_slot = _proxy.refused_slot
_CONFIG_PLATFORMS = _proxy.CONFIG_PLATFORMS

# The longest live topology plan of a platform, identity checks included. Without ELS that is an SRX240 with its private
# VLAN source (`non_els_srx_vlans`, not in the public catalogue): four tables, the chassis cluster and the version.
_TOPOLOGY_COMMANDS = {"juniper_junos": 11, "juniper_junos_els": 15}


def command_cap(tool, platform):
    """The most commands of one call on one target where the plan of the platform sets it, or None."""
    return _TOPOLOGY_COMMANDS.get(platform) if tool == "topology" else None


_config_branch = _proxy.config_adapter
_CONFIG_FAMILIES = ((_CONFIG_PLATFORMS, _config_branch),)
_config_diff_mode = _proxy.live_comparison
_TRIAGE_HEALTH_IDENTITY = _proxy.TRIAGE_IDENTITY
_TRIAGE_ROUTING = {profile: (identity, "route_lookup") for profile, identity in _proxy.TRIAGE_IDENTITY.items()}
_TRIAGE_PORT_KINDS = _proxy.TRIAGE_PORT_KINDS
_TRIAGE_PORT_PROFILES = _proxy.TRIAGE_PORT_PROFILES
authorize_triage_port = _proxy.authorize_triage_port
_authorize = _proxy.authorize_query
check_log_window = _proxy.check_log_window
_role_rate_cost = _proxy.rate_cost


def mac_vlan_read(section, args):
    return (section.catalog_platform() in _proxy.MAC_VLAN_PROFILES and args.get("table") == "mac_entry"
            and "vlans" in section.enabled_queries)
