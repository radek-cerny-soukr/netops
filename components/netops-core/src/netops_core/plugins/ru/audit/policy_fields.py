"""Ruckus Unleashed policy fields and firmware format."""

import re

from netops_core.config.policy import _intent_list, _prefix, _require

# Ruckus Unleashed firmware: five numeric components.
RUCKUS_VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){4}")
RUCKUS_FLAGS = {"allow_open_guest", "ntp_required", "syslog_required", "snmp_v3_required",
                "wpa3_required", "pmf_required"}
POLICY_FIELDS = {
    "ruckus": RUCKUS_FLAGS | {"minimum_firmware", "management_prefixes"},
}


def validate_policy(data, platform, version_pattern):
    if platform != "ruckus":
        return
    for field in RUCKUS_FLAGS & data.keys():
        _require(type(data[field]) is bool, "Ruckus policy " + field + " must be boolean")
    if "minimum_firmware" in data:
        version = data["minimum_firmware"]
        _require(isinstance(version, str) and version_pattern.fullmatch(version),
                 "minimum_firmware must have five numeric components")
    if "management_prefixes" in data:
        _intent_list(data["management_prefixes"], _prefix, "management_prefixes")
