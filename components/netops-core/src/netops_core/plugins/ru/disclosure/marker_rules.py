"""Unleashed stores the section name after the withheld marker."""

import re

from netops_core.disclosure_strict.markers import RUCKUS_WITHHELD

v1_lines = {"ruckus-unleashed": (re.escape(RUCKUS_WITHHELD) + r" [^\r\n]+",)}
