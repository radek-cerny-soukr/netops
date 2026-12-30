"""Diagnostic names that the Helper may include in an audit record."""

from .fortios_diagnostics import SPEEDTEST


def recipe_known(value, ssh_platform, *, rules):
    if value == SPEEDTEST:
        return ssh_platform in ("fortinet", "fortios")
    if value in {"ping", "traceroute", "sniffer", "sessions", "flow", "nslookup", "http_probe",
                 "health_check_verify", "logs"}:
        return True
    return ssh_platform == "fortiadc" and (
        value in rules.adc_log_recipes or value in rules.adc_state_recipes
        or value in {"disk_usage", "ntp_status", "admin_sessions", rules.packet_capture})
