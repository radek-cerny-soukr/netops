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


def grammars():
    from .disclosure_strict.grammars import cisco_ios, cisco_nxos, log_cisco_ios, log_cisco_nxos

    return cisco_ios.GRAMMAR, cisco_nxos.GRAMMAR, log_cisco_ios.GRAMMAR, log_cisco_nxos.GRAMMAR
