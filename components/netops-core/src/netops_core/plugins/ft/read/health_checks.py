"""The FortiOS health check entry points."""

from .triage_health import (
    CRASH_LOG_QUERY, FAULT_FOUND, INCOMPLETE, NO_FAULT, PLANNED_READS, REQUIRED, STEPS,
    Unparsed, UnsupportedPlatform, _NEXT, _expiry, _metric,
    crash_log, ha_checksum, multi_vdom, ntp_status, ports_of_vdom, run, sdwan_health,
)
