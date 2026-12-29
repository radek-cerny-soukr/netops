from __future__ import annotations

from functools import cache
from types import SimpleNamespace

from netops_core import api, registry
from netops_core.read.triage_health import (  # noqa: F401
    REASONS, VERDICTS, _keep_unparsed, _key, _lines, _nonblank_lines, _once as _core_once, _utc, missing_read,
)

from . import deferred
from .normalization import parse_identity  # noqa: F401  (shared with the Junos host)

# The host itself binds these rules. Loading one must not construct the host again.
_NO_HOST = SimpleNamespace(host=None)


@cache
def _health_rule(name):
    from . import plugin_host
    return plugin_host.capability("triage_health." + name, "fortios", services=_NO_HOST)


def __getattr__(name):
    if name in {"STEPS", "PLANNED_READS", "REQUIRED", "IDENTITIES", "SDWAN_NOT_RUNNING", "CRASH_LOG_QUERY",
                "_NEXT", "_CRASH_ENTRY", "_CRASH_INTERVAL", "_CRASH_MAX", "_CRASH_KILLED"}:
        return _health_rule(name.lstrip("_"))
    if name in {"EXOS_HEALTH_QUERIES", "EXOS_LOG_TESTED", "_exos_match", "_exos_memory", "_exos_cpu",
                "_exos_temperatures", "_exos_hardware", "_exos_stacking"}:
        return getattr(_exos(), name)
    raise AttributeError(name)


class UnsupportedPlatform(ValueError):
    pass


class Unparsed(ValueError):
    pass


def _parse(function, *args, **keywords):
    """Keep the exceptions caught by Helper callers on the outside of the plugin boundary."""
    try:
        return function(*args, **keywords)
    except api.Unparsed as error:
        raise Unparsed(*error.args) from error
    except api.UnsupportedPlatform as error:
        raise UnsupportedPlatform(*error.args) from error


# The FortiOS rules are in the Fortinet plugin, the Switch Engine rules in the Extreme plugin; both load on first use.
def _fortios():
    from . import plugin_host
    return plugin_host.family_layer("fortinet", "read.health_parsers")


def _exos(name="read.triage_health_exos"):
    """A Switch Engine triage module of the Extreme plugin; triage_port reaches its module here as well."""
    from . import plugin_host
    return plugin_host.xt_layer(name)


def vdom_scope(text):
    return _parse(_fortios().vdom_scope, text)


def identity(text):
    return _parse(_fortios().identity, text)


def firmware_support(ident, tested, function):
    return _parse(_fortios().firmware_support, ident, tested, function)


def performance(text):
    return _parse(_fortios().performance, text)


def ha_status(text):
    return _parse(_fortios().ha_status, text)


def autoupdate_versions(text):
    return _parse(_fortios().autoupdate_versions, text)


def physical_interfaces(text, *, identity=None):
    return _parse(_fortios().physical_interfaces, text, identity=identity)


def sdwan_health(text):
    return _parse(_fortios().sdwan_health, text)


def hardware_sensors(text, start, end):
    return _parse(_fortios().hardware_sensors, text, start, end)


def crash_log(text, start, end):
    return _parse(_fortios().crash_log, text, start, end)


def run(read, clock):
    from . import plugin_host
    return _parse(_fortios().run, read, clock, call=plugin_host.plugin_call)


def _once(pattern, text):
    return _parse(_core_once, pattern, text)


def firmware_fields(support):
    return {"firmware_support": support}


def exos_firmware(identity, version_text, function, *builds):
    return _exos().exos_firmware(identity, version_text, function, *builds)


def run_exos(read, clock):
    from . import normalization
    return _exos().run_exos(read, clock, normalization=normalization)


@deferred.once
def _hdiag():
    from . import plugin_host
    rules = registry.layer(api.Family.CISCO, "read.hdiag")
    rules.bind(plugin_host.host)
    return rules


# Keep the old exports lazy, including the two log constants used by the EOS host.
_FHRP = {
    "NXOS_GATEWAY_QUERIES", "XE_DETAIL_KEYS", "_FHRP_AFTER_AUTH", "_FHRP_AUTH", "_NXOS_GATEWAY_IGNORED",
    "_NXOS_HSRP_GROUP", "_NXOS_HSRP_HISTORY", "_NXOS_VRRP_GROUP", "_NXOS_VRRP_TRANSITION", "_XE_CHANGES",
    "_XE_FHRP_LABELS", "_XE_FHRP_OTHER", "_XE_GROUP", "_XE_SLA_FIELDS", "_XE_TRACK_CONSUMER",
    "_XE_TRACK_HEADER", "_XE_TRACK_OBJECT", "_XE_TRACK_PORT", "_XE_TRACK_STATE", "_XE_TRACK_TYPE", "_xe_blocks",
    "nxos_gateway_detail", "xe_detail", "xe_gateway_detail", "xe_ip_sla", "xe_redact_fhrp", "xe_tracking",
}
_LOG_CISCO = {
    "EOS_SEVERITIES", "_HELPER_NOTE", "_IOS_LOG_PAGER", "_IOS_LOG_SEVERITY", "_IOS_LOG_TIMESTAMP",
    "_NXOS_LOG_ENTRY", "_NXOS_LOG_IFACE", "_NXOS_MONTHS", "_XE_CLOCK_DATE", "_XE_LOG_BUFFER", "_XE_LOG_ENTRY",
    "_XE_LOG_INTERFACE", "_XE_MONTHS", "_xe_log_clock", "_xe_log_stamp", "ios_log_warnings", "nxos_log_history",
    "nxos_logging_info", "xe_log_history",
}
_DIAGNOSTICS = {
    "_XE_NUMBER", "_XE_CPU", "_XE_POOL", "_XE_FAN", "_XE_TEMP", "_XE_POWER", "xe_cpu", "xe_memory",
    "xe_environment", "xe_platform_resources", "_XE_NTP_HEADER", "_XE_NTP_LEGEND", "_XE_NTP_CANDIDATE",
    "_XE_NTP_PEER", "xe_ntp_status", "xe_ntp_associations", "XE_HEALTH_QUERIES", "C9800_HA_QUERIES",
    "IOS_HEALTH_QUERIES", "IOS_HEALTH_TESTED", "XE_HEALTH_TESTED", "run_ios_health", "NXOS_HEALTH_QUERIES",
    "_NXOS_LOAD", "_NXOS_CPU", "_NXOS_MEMORY", "_NXOS_TREND", "_NXOS_PROCESS", "_NXOS_MODULE",
    "_NXOS_NTP_STATUS", "_NXOS_NTP_PEER", "nxos_resources", "nxos_cpu_trend", "nxos_modules",
    "nxos_environment", "nxos_ntp", "run_nxos",
}


_shared_attribute = __getattr__


def _diagnostic_attribute(name):
    if name in _DIAGNOSTICS:
        return getattr(_hdiag(), "triage_health__" + name)
    if name in _FHRP:
        return getattr(registry.layer(api.Family.CISCO, "read.fhrp"), name)
    if name in _LOG_CISCO:
        return getattr(registry.layer(api.Family.CISCO, "read.log_cisco"), name)
    return _shared_attribute(name)


__getattr__ = _diagnostic_attribute
