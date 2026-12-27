"""EOS contributions to the shared credential and command grammars."""
import re


def protocol_rules(_rule):
    return (
        # EOS `mac security` / `key <ckn> 0|7|8a <cak>`: the types the EOS dialect masks (secret_syntax_cisco.py).
        ("protocol-key", "macsec-key", _rule(r"^\s*key\s+[0-9a-f]+\s+(?:[0-9]|8a)\s+")),
        ("protocol-key", "isis-authentication-key",
         _rule(r"(?:^|\s)(?:isis\s+)?authentication\s+(?:key-id\s+\d+\s+algorithm\s+\S+\s+(?:rfc-5310\s+)?)?key"
               r"(?:\s+(?:[0-9]|8a))?\s+")),
    )


def macsec_context(rule, section):
    if rule == "macsec-key" and not re.search(r"(?i)\bmac(?:sec| security)\b", section):
        return False
    return True


def dialect_rules(_r, _T, _V):
    return (
        # EOS ``mac security`` / ``profile P`` / ``key <ckn> [0|7|8a] <cak>``: the CKN is an identifier, the CAK the value.
        ('macsec-key', _r(r'^key\s+[0-9a-f]+\s+(?:[0-9]|8a)\s+' + _V), 'token'),
        # EOS IS-IS: ``isis authentication [key-id N algorithm A [rfc-5310]] key [0|7|8a] <key> [level-N]`` on an
        # interface, ``authentication … key …`` under ``router isis``.
        ('isis-key', _r(r'(?:^|\s)(?:isis\s+)?authentication\s+(?:key-id\s+\d+\s+algorithm\s+\S+\s+(?:rfc-5310\s+)?)?'
                        r'key' + _T + r'\s+' + _V), 'token'),
    )
