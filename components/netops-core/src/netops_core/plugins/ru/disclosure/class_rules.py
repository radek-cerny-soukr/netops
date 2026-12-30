"""Ruckus Unleashed and ZoneFlex credential rules."""
import re

PASSPHRASE_ASSIGNMENT = re.compile(r"(?im)^([ \t]*passphrase[ \t]*=[ \t]*)[^\r\n]*")


def snmp_rules(_rule):
    return (
        ("snmp-v3-key", "ruckus-phrase", _rule(r"(?:authentication\s+pass\s+phrase|privacy\s+phrase)\s*=\s*")),
        ("snmp-community", "ruckus-community", _rule(r"r[ow]\s+community\s*=\s*")),
    )


def radius_rules(_rule):
    return (
        ("aaa-shared-secret", "zoneflex-radius", _rule(r"^\s*(?:auth|acct)\(p\)\s+secret\s*:\s*")),
        ("aaa-shared-secret", "ruckus-radius", _rule(r"(?:radius|accounting|auth(?:entication)?\s+server)\s+"
                                                      r"(?:key|secret)\s*=\s*")),
    )


def wifi_rules(_rule):
    return (
        ("psk", "zoneflex-wep-key", _rule(r'^\s*key\s*[1-4]\s*:\s*(?:64|128)-bit\s+(?:hex|ascii)\s+"')),
        ("psk", "ruckus-key", _rule(r"^\s*(?:WEP\s+)?(?:Key|PSK|Dynamic\s+PSK|Guest\s+Friendly\s+Key)\s*=\s*")),
    )
