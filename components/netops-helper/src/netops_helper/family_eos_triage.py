"""Arista EOS: the steps of the diagnostics that only EOS has.

engine_triage.py asks for a step by its name at a fixed point and hands over the engine, whose names are read at each
use. Only engine_triage.py imports this module."""

from __future__ import annotations

PLATFORMS = frozenset({"arista_eos"})
DIAGNOSTICS = {"triage_port": PLATFORMS}


def triage_port(engine, auth, triage, interface, domain):
    return engine._triage_port_eos(auth, interface, domain)
