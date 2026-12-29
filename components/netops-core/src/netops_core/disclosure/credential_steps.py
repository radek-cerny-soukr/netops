"""Steps of the Helper credential rules that read ``set`` configuration lines (moved from H/sanitize of 1.0.23).

Pure functions, the family-neutral part: the same step serves FortiOS/FortiADC (an indented ``set`` line inside a
``config`` block) and the Junos display set form (an unindented line); the FortiOS context is a parameter. The plugin
that knows the context of its family (``plugins.ft.disclosure.credential_steps``) supplies it; the role keeps the order
of its rules and calls these steps.

``redact_labeled_values`` is the step of the labelled values that Core classifies as secrets, ``credential_attributes``
is the last step of the credential rules: the value of a ``set <attribute> <value>`` line whose attribute names a
credential, with the rest of a private key block whose armor such a line holds (``private_key_rests``).
"""
from __future__ import annotations

import re

from .. import credential_attributes as _attributes
from ..secret_classes import labeled_redaction_spans
from .sanitize_rules import LOG_PRIVATE_PEM
from .tracked_spans import edits, sub


def _juniper_masking():
    from ..api import Family
    from ..registry import layer

    return layer(Family.JUNIPER, "disclosure.kmask")


def _arista_masking():
    from ..api import Family
    from ..registry import layer

    return layer(Family.ARISTA, "disclosure.kmask")


def _cisco_masking():
    from ..api import Family
    from ..registry import layer

    return layer(Family.CISCO, "disclosure.kmask")


def redact_labeled_values(value):
    """The value after routing_key, service_key or activation-code that Core classifies as a secret (1.0.19,
    netops_core.secret_classes.labeled_redaction_spans: plain and escaped JSON, free text), as the gateway and the
    FortiOS value rules mask it. Idempotent: a placeholder is never masked again."""
    spans = labeled_redaction_spans(str.__str__(value))
    return edits(value, [(start, end, "<REDACTED>") for start, end in spans]) if spans else value


def credential_attributes(value, forti=None):
    """The last step (class credential-attribute, netops_core.credential_attributes): the value of a ``set
    <attribute> <value>`` configuration line whose attribute names a credential. ``forti``: whether the text holds a
    FortiOS/FortiADC ``config`` block (an indented ``set`` line is then one of it); None reads it from the text. The
    context is taken before any edit. Idempotent: a placeholder of an earlier rule is never masked again."""
    plain = str.__str__(value)
    if "set" not in plain:
        return value
    if forti is None:
        forti = _attributes.forti_context(plain)
    rests = private_key_rests(plain, forti)
    if rests:
        value = edits(value, rests)
    return sub(_attributes.SET_LINE,
               lambda match: _attributes.mask_set_line(match.group(0), lambda: "<REDACTED>",
                                                                 forti=forti)[0], value)


_PRIVATE_KEY_ARMOR = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")


def private_key_rests(plain, forti):
    """(start, end, placeholder) for the rest of every private key block whose BEGIN armor lies in a ``set`` line value
    that class credential-attribute masks: the step masks the armor with the value, so the later layers (the proxy and
    the product, whose KEY_BEGIN also reads `RSAPRIVATE KEY`) no longer see where the block starts and would show its
    body on the next lines. The block (LOG_PRIVATE_PEM, up to its END armor or the end of the text) after the end of
    that line is hidden here; the step then only adds masks to what the later layers hide."""
    changes = []
    for block in LOG_PRIVATE_PEM.finditer(plain):
        line_start = plain.rfind("\n", 0, block.start()) + 1
        line = _attributes.SET_LINE.match(plain, line_start)
        if line is None or line.end() <= block.start():
            continue
        rest = plain.find("\n", line.end())
        if rest < 0 or rest + 1 >= block.end():
            continue   # the whole block lies on the masked line
        masked, count = _attributes.mask_set_line(line.group(0), lambda: "<REDACTED>", forti=forti)
        if count and not _PRIVATE_KEY_ARMOR.search(masked):
            changes.append((rest + 1, block.end(), "<PRIVATE-KEY-REDACTED>"))
    return changes
