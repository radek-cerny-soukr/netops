"""FortiOS/FortiADC context of the Helper credential-attribute step (1.0.24).

The step itself (``set <attribute> <value>`` lines, the rest of a private key block, labelled values) is family-neutral
and lives in ``netops_core.disclosure.credential_steps`` (the Junos display set form uses it as well). What belongs to
FortiOS is the context: whether the text holds a ``config`` block, which makes an indented ``set`` line one of FortiOS.
It is decided before the step edits anything, as the original did.
"""
from __future__ import annotations

from netops_core import credential_attributes as _attributes
from netops_core.disclosure import credential_steps as _steps


def forti_credential_attributes(value):
    """The credential-attribute step with the FortiOS context of ``value`` (taken before any edit)."""
    return _steps.credential_attributes(value, _attributes.forti_context(str.__str__(value)))
