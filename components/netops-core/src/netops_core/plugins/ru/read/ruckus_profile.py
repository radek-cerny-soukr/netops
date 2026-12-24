"""Versioned redaction profiles for Ruckus reads."""

LEGACY_PROFILE = 'ruckus_unleashed-allowlisted-1'
RUCKUS_PROFILE = 'ruckus_unleashed-full-2'
REDACTION_VERSION = 2


def uses_scoped_ssh_redaction(platform, query):
    return (platform, query) in (
        ("ruckus_unleashed", "config_settings"), ("ruckus_zoneflex", "wlans"), ("ruckus_zoneflex", "snmp"),
    )
