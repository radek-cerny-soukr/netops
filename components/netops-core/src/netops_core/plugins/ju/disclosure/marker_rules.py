"""Junos markers with a single diff sign."""

import re

from netops_core.disclosure_strict.markers import JUNOS_MARKER

diff_prefixes = {"juniper-junos": ("+ ", "- ")}
v1_lines = {"juniper-junos": (r"[+-] " + re.escape(JUNOS_MARKER),)}
