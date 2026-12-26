"""FortiOS/FortiADC text redaction rules of the Helper: `ENC` values, the log branch and the SNMP config sections
(moved from H/sanitize of 1.0.23).

Pure functions. The role keeps the dispatchers (``redact_device_log``, ``_snmp_spans``) and calls these for the
Fortinet branches; the services of the role (``mask_log_values``) come through the host contract. The SNMP config
sections are a context (``SnmpSections``) of the generic ``sanitize_rules.snmp_line_spans``.
"""
from __future__ import annotations

from netops_core.disclosure.embedded_credentials import (
    FORTI_ENC as FORTI_ENC, SnmpSections as SnmpSections, _forti_enc as _forti_enc,
    _replace_forti_enc as _replace_forti_enc,
    _wtp_128_length_password_capability as _wtp_128_length_password_capability,
)
from netops_core.disclosure.sanitize_rules import LOG_HTTP_STRUCTURED_AUTH, LOG_TACACS_KEY
from netops_core.host import HelperSanitize

from .sanitize_forti import LogPatterns

# The Helper profiles whose device log has the rules of `redact_log`.
LOG_PLATFORMS = frozenset({"fortinet", "fortiadc"})


def redact_log(output, platform, *, sanitize: HelperSanitize, patterns=None):
    """The Fortinet branches of ``redact_device_log``: FortiOS `set <secret>` lines and, for FortiADC, the HTTP
    credentials of a log message."""
    if patterns is None:
        patterns = LogPatterns(sanitize)
    if platform in LOG_PLATFORMS:
        output = sanitize.mask_log_values(output, patterns._LOG_FORTINET_SET, patterns._LOG_FORTINET_QUOTED_SET,
                                          LOG_TACACS_KEY)
    if platform == "fortiadc":
        output = sanitize.mask_log_values(output, LOG_HTTP_STRUCTURED_AUTH, patterns._LOG_ADC_HTTP_FIELD,
                                          patterns._LOG_ADC_HTTP_HEADER)
    return output
