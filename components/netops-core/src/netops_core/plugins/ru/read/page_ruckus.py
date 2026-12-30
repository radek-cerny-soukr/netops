"""Ruckus SSH page steps for Unleashed and the standalone ZoneFlex read."""

from __future__ import annotations

PLATFORMS = frozenset({"ruckus_unleashed", "ruckus_zoneflex"})
STANDALONE_PLATFORMS = frozenset({"ruckus_zoneflex"})


def vendor_text(p, *, services, allowlist, redact_read):
    if p.normalized == "ruckus_unleashed" and not p.device_log:
        if p.ruckus_settings:
            p.ruckus_config_refused = services.cli_refused(p.normalized, p.output, command=p.command)
            p.output = "" if p.ruckus_config_refused else allowlist(p.output)
        else:
            p.output = redact_read(p.output)


def mask(p, *, services):
    """Keep the classified settings labels and recheck session values."""
    return services.redact_log(p.output) if p.ruckus_settings else None


def masked_text(p, *, wifi_payload):
    if p.ruckus_settings and not p.ruckus_config_refused:
        p.ruckus_wifi = wifi_payload()


def _config_refused(p):
    return p.ruckus_config_refused


def refused_text(p, *, missing):
    if p.normalized == "ruckus_unleashed" and missing(p.cleaned):
        return "The device has no access point, WLAN or client with that MAC address or name"
    return None


def identity(p, *, parse_identity, firmware_identity, firmware_fields):
    if p.normalized == "ruckus_unleashed" and not p.offset:
        found = parse_identity(p.cleaned) if p.query == "system_info" else firmware_identity()
        p.labels.update(firmware_fields(*found))


def _settings_fields(p):
    if p.ruckus_settings:
        from . import logs_ruckus
        return {"redaction_version": logs_ruckus.ruckus_profile().REDACTION_VERSION}
    return {}


def _wifi_fields(p, *, parsers, wifi_payload):
    if p.ruckus_wifi is None and p.normalized == "ruckus_unleashed" and p.query in parsers():
        return wifi_payload()
    return {}


def response(p, result, *, sanitize_object):
    if p.ruckus_wifi is not None:
        # Recheck known session values on every page of the scoped listing.
        result.update(sanitize_object(p.ruckus_wifi))


def cache_labels(p, cache_labels):
    if p.ruckus_wifi is not None:
        cache_labels["_ruckus_wifi"] = p.ruckus_wifi


def standalone_read(read):
    """ZoneFlex has its own read, without the common steps."""
    return read()
