"""FortiOS and FortiADC markers in stored configuration records."""

import re

from netops_core.disclosure_strict.markers import FORTI_UNCLASSIFIED, FORTI_UNSUPPORTED

VALUE_PREFIXES = ("edit ",)
EDIT = VALUE_PREFIXES[0] + FORTI_UNCLASSIFIED
family_markers = {"forti": (FORTI_UNCLASSIFIED, FORTI_UNSUPPORTED, EDIT)}
v1_lines = {
    "forti": (r"[ \t]*" + re.escape(EDIT),
              r"[ \t]*set [^ \t]+ (?:" + re.escape(FORTI_UNCLASSIFIED) + "|" + re.escape(FORTI_UNSUPPORTED) + ")"),
}
