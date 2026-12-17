"""Fortinet device log reads in the response redaction (the Fortinet part of ``netops_helper.device_logs``, 1.0.23).

The Helper keeps the dispatcher ``strip_log_output``; for a Fortinet call it asks this module whether the read is a
log read: the ``ssh_read`` queries of FortiOS and FortiADC (``LOG_QUERIES``, merged by the role into its table
under the platform names ``fortinet`` and ``fortiadc``) or a ``fortios_diagnostics`` recipe (``is_log_recipe``).
"""
from __future__ import annotations

from netops_core.plugins.ft.read import fortiadc_diagnostics

LOG_QUERIES = {
    "fortinet": frozenset({"config_error_log", "crash_log", "ha_history", "sdwan_interface_quality",
                           "sdwan_sla_history", "wifi_events"}),
    "fortiadc": frozenset({"log_files", "log_list_attack", "log_list_traffic"}),
}


def is_log_recipe(recipe) -> bool:
    return isinstance(recipe, str) and (recipe == "logs" or recipe in fortiadc_diagnostics.RECIPES)
