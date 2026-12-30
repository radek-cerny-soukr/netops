"""Compatibility access to embedded credential rules without an active role or host."""
from ..api import Family
from ..registry import layer

_sanitize = layer(Family.FORTINET, "disclosure.sanitize")
FORTI_ENC = _sanitize.FORTI_ENC
SnmpSections = _sanitize.SnmpSections
_forti_enc = _sanitize._forti_enc
_replace_forti_enc = _sanitize._replace_forti_enc
_wtp_128_length_password_capability = _sanitize._wtp_128_length_password_capability
