"""EOS keeps one space before the marker of an indented statement."""

import re

from netops_core.disclosure_strict.markers import EOS_MARKER

indented = {"arista-eos": (" ",)}
v1_lines = {"arista-eos": (" " + re.escape(EOS_MARKER),)}
