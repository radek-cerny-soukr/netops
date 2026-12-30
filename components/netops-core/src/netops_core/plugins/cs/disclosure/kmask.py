"""Cisco contributions to the shared credential rules and strict projection."""

import re


def class_rules(_rule):
    return (
        ("password-hash", "cisco-typed", _rule(r"(?:password|key|key-string|md5)\s+[67]\s+")),
    )


POSITIONAL_TYPE_RULE_NAMES = ("cisco-typed",)

IOS_MARKER = "<UNVERIFIED:cisco-ios-opaque-line>"
NXOS_MARKER = "<UNVERIFIED:cisco-nxos-opaque-line>"

MARKERS_1_0_17 = {
    "cisco-ios": (IOS_MARKER,),
    "cisco-nxos": (NXOS_MARKER,),
}

FAMILIES = {
    "cisco_ios": "cisco-ios",
    "cisco_xe": "cisco-ios",
    "cisco_nxos": "cisco-nxos",
}

_LINE_MARKERS = {
    "cisco-ios": IOS_MARKER,
    "cisco-nxos": NXOS_MARKER,
}

_INDENTED = {"cisco-ios": (" ", "\t"), "cisco-nxos": (" ",)}

_V1_LINES = {
    "cisco-ios": (" " + re.escape(IOS_MARKER),),
    "cisco-nxos": (" " + re.escape(NXOS_MARKER),),
}


# Individual lookups before enumeration use the field names of MarkerRegistry.
families = FAMILIES
family_markers = MARKERS_1_0_17
line_markers = _LINE_MARKERS
indented = _INDENTED
v1_lines = _V1_LINES


def grammars():
    from .disclosure_strict.grammars import cisco_ios, cisco_nxos, log_cisco_ios, log_cisco_nxos

    return cisco_ios.GRAMMAR, cisco_nxos.GRAMMAR, log_cisco_ios.GRAMMAR, log_cisco_nxos.GRAMMAR


# Public multi-line data of IOS: certificate bodies and pubkey-chain key-strings, indented, up to their `quit`.
_PUBLIC_BLOCK = re.compile(r'(?:certificate(?:\s+(?:self-signed|ca))?\s+[0-9A-Fa-f]{1,40}|key-string)\s*', re.I)
_QUIT = re.compile(r'quit\s*', re.I)


def octet_rule(_r, _T, _V):
    # NX-OS ``key chain KC macsec`` / ``key 1000`` / ``key-octet-string [0|7] <cak> cryptographic-algorithm A``.
    return ('key-octet-string', _r(r'(?:^|\s)key-octet-string' + _T + r'\s+' + _V), 'token')


def to_end(extent, dialect):
    return extent == 'rest-ios' and dialect == 'ios'


def skip_rule(label, dialect):
    # IOS takes the ordinary key rule, which masks the rest of the line.
    return label == 'macsec-key' and dialect == 'ios'


def starts_public_block(dialect, body):
    return dialect == 'ios' and _PUBLIC_BLOCK.fullmatch(body) is not None


def ends_public_block(body):
    return _QUIT.fullmatch(body) is not None
