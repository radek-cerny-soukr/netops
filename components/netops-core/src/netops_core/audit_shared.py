"""Definitions that the audit layers of several plugins share: the parse error of a configuration parser and the
hit record of a management rule. A plugin imports no other plugin, so a definition that two plugins need lives here
in Core and each plugin imports it by name."""

from __future__ import annotations


class ParseError(Exception):
    pass


def hit(key, section, line, code, count=1):
    return {"object_key": key, "section": section, "line": line or 0,
            "evidence": {"code": code, "count": count}}
