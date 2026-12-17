"""Names the Fortinet Helper writes itself when the device names none (the Fortinet part of
``netops_helper.derived_visibility.DEFAULT_IDENTIFIERS``, 1.0.23).

A FortiOS device without VDOMs has the single VDOM ``root``; the Helper reports it in ``vdom`` and ``current_vdom``
although no text of the device shows it. The role passes ``DEFAULT_IDENTIFIERS`` to the generic projection of
``netops_core.disclosure.derived_strict`` (``project``/``strict_result``, argument ``defaults``).
"""
from __future__ import annotations

DEFAULT_IDENTIFIERS = {"vdom": "root", "current_vdom": "root"}
