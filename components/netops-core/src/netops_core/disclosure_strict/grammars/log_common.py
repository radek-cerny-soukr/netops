"""Device logs in the strict view: the record header stays, the body only for a closed list of network states.

The generic log grammar and its pattern atoms are the Core module ``netops_core.disclosure.strict_log`` and are
re-exported here for the platform log grammars.
"""

from netops_core.disclosure.strict_log import (  # noqa: F401  (re-exported)
    ADDRESS, CLOCK, COVERAGE, HOST, IF, IPV4, IPV6, ISO_STAMP, KIND, MAC, MONTH, NAME, NUMBER, REASON, TAG, LogGrammar,
)
