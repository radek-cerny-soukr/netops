"""Versioned redaction profiles for Ruckus reads."""

LEGACY_PROFILE = 'ruckus_unleashed-allowlisted-1'
RUCKUS_PROFILE = 'ruckus_unleashed-full-2'
REDACTION_VERSION = 2
# The key of the capture metadata with the time of an identity that an earlier call read.
IDENTITY_READ_AT = 'firmware_read_at'


def uses_scoped_ssh_redaction(platform, query):
    return (platform, query) in (
        ("ruckus_unleashed", "config_settings"), ("ruckus_zoneflex", "wlans"), ("ruckus_zoneflex", "snmp"),
    )
