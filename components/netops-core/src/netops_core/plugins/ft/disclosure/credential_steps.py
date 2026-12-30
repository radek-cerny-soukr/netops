"""FortiOS/FortiADC context of the Helper credential-attribute step (1.0.24).

The step itself (``set <attribute> <value>`` lines, the rest of a private key block, labelled values) is family-neutral
and lives in ``netops_core.disclosure.credential_steps`` (the Junos display set form uses it as well). What belongs to
FortiOS is the context: whether the text holds a ``config`` block, which makes an indented ``set`` line one of FortiOS.
It is decided before the step edits anything, as the original did.
"""
from __future__ import annotations

import re

from .class_rules import name_exception

_FORTI_BLOCK = re.compile(r"(?m)^[ \t]*config[ \t]+[A-Za-z]")


def forti_context(text: str) -> bool:
    return _FORTI_BLOCK.search(text) is not None


def set_line(platform, indent, context):
    return platform in ("fortios", "fortiadc") or (platform is None and bool(indent) and bool(context))


def set_attribute(words):
    """Keep the ENC marker and mask the remaining words as one value."""
    name, first = words[0][2], 1
    if first < len(words) and words[first][2] == "ENC":
        first += 1
    if first >= len(words) or name_exception(name):
        return None
    return words, name, first


def forti_credential_attributes(value):
    """The credential-attribute step with the FortiOS context of the unedited value."""
    from netops_core.disclosure.credential_steps import credential_attributes

    return credential_attributes(value, forti_context(str.__str__(value)))
