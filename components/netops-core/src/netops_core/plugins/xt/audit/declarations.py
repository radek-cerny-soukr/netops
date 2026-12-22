"""The checks a module of the audit layer declares, recorded at import until the Auditor assembles its rule engine."""

from netops_core.rules import Check


def declarations():
    """A decorator that records a check of the calling module (as rules.Check, in declaration order), and the
    function that returns them for the Auditor's rule engine (registry layer audit.checks_<os>)."""
    recorded = []

    def check(name, contextual=False, status=None, **options):
        def register(function):
            recorded.append(Check(name, function, contextual, status, **options))
            return function

        return register

    def checks():
        return tuple(recorded)

    return check, checks
