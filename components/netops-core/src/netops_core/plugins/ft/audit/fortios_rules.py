"""Collect FortiOS declarations locally until the host assembles its RuleEngine."""


def declarations():
    definitions = []

    def check(name, **options):
        def register(function):
            definitions.append((name, function, options))
            return function
        return register

    def checks():
        from netops_core.rules import Check

        return tuple(Check(name, function, **options) for name, function, options in definitions)

    return check, checks
