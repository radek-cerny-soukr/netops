"""Ruckus rules of the Helper proxy for one read: its arguments, the permission of a tool and its cost.

The role keeps the order of the checks and calls these functions at the place of each rule; a function that answers
`None` or `False` says the rule is not of Ruckus. Services of the role arrive as parameters. Refusals are
`netops_core.read.authorize.ScopeRefused` and `netops_core.tools.PlanArgumentError`; the role converts them.
"""
from __future__ import annotations

import re

from netops_core import tools
from netops_core.read.authorize import require

from .triage_wifi_ruckus import ruckus_client_query

auth__ADMIN_BOUNDED_PLATFORMS = ("ruckus_unleashed", "ruckus_zoneflex")
inventory__ADMIN_BOUNDED_PLATFORMS = auth__ADMIN_BOUNDED_PLATFORMS

# Unleashed snapshots stay in memory: their comparison has no stored baseline.
CONFIG_PLATFORMS = ("ruckus_unleashed",)
TRIAGE_IDENTITY = {"ruckus_unleashed": "system_info"}
WIFI_TRIAGE_PROFILES = ("ruckus_unleashed",)
# A value outside the enrolled list that the Helper engine verifies against what the target itself listed.
LISTED_SLOT_KINDS = ("ruckus_wlan_name",)
ROLE_PATTERNS = {
    "ruckus_wlan_name": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}"),
}


def verified_by_listing(kind):
    return kind in LISTED_SLOT_KINDS


def snapshot_aliases(name, args):
    return name == "base_snapshot" and args.get(name) == "baseline" and args.get("platform") not in CONFIG_PLATFORMS


def refused_slot(folded, kind):
    if kind == "ruckus_wlan_name":
        return folded == "all"
    return None


def capture_refusal(platform, normalized, section_rule):
    """The (field, hint) of the refused config_read argument, or None; `section_rule` is the one of the section."""
    if platform == "ruckus_unleashed":
        if normalized["section"] != "all":
            return section_rule
        if normalized.get("approve_baseline", False):
            return "approve_baseline", "Unleashed snapshots support in-memory comparison"
    return None


def authorize_account(tool, section, bounded_role):
    if section.catalog_platform() == "ruckus_zoneflex" and section.account_role == bounded_role:
        require(tool == "ssh_read", "account_role")


def authorize_wifi_triage(args, section):
    if section.catalog_platform() != "ruckus_unleashed":
        return False
    if args.get("name") is not None:
        raise tools.PlanArgumentError("name", "Ruckus Unleashed requires mac or ip")
    require({"system_info", ruckus_client_query(args.get("mac"))} <= set(section.enabled_queries),
            "enabled_queries")
    return True


def authorize_locate(section, reader):
    """True when locate_endpoint asks an Unleashed system and `reader` (the role's rule) accepts it."""
    if section.catalog_platform() != "ruckus_unleashed":
        return False
    require(reader(section), "enabled_queries")
    return True


def rate_cost(tool, args, section):
    if tool == "ssh_read" and args and args.get("platform") == "ruckus_unleashed":
        # The enrolled identity query can accompany a fresh read; redeemed pages are free.
        return 1 + (not args.get("offset") and args.get("query") != "system_info"
                    and section is not None and "system_info" in section.enabled_queries)
    if tool == "locate_endpoint" and section is not None and section.catalog_platform() == 'ruckus_unleashed':
        return min(2, section.rate_limit["requests"])
    if tool == "config_read" and args is not None and args.get("platform") == "ruckus_unleashed":
        if args.get("snapshot_id"):
            return 0
        return 1 + (section is not None and "system_info" in section.enabled_queries)
    return None
