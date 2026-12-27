"""Arista EOS: the steps of the diagnostics that only EOS has.

engine_triage.py asks for a step by its name at a fixed point and hands over the authorized port triage callback."""

from __future__ import annotations

PLATFORMS = frozenset({"arista_eos"})
DIAGNOSTICS = {"triage_port": PLATFORMS}


def triage_port(auth, interface, domain, *, triage_port_eos):
    return triage_port_eos(auth, interface, domain)
