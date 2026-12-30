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


PLATFORM = "fortios"
FORTIOS_PREFIX = "fortios.management."


def management_checks(entries, resolve) -> dict:
    """Resolve only matching entries, in the order supplied by the catalogue or discovery."""
    return {name.removeprefix(FORTIOS_PREFIX): resolve(entry)
            for name, entry in entries if name.startswith(FORTIOS_PREFIX)}


def discovered_checks(checks, operations, capability) -> dict:
    """Use published operations only. Discovery may have skipped an unreadable catalogue."""
    entries = ((op.name, op) for op in operations if op.os == PLATFORM)
    return management_checks(entries, lambda op: checks[capability(op.name, op.os).check])
