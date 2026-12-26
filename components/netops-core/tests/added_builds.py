"""Builds the FortiOS triage was qualified on after the results of NetOps 1.0.23 were pinned."""

ADDED_BUILDS = frozenset({"FortiGate-60F 7.6.9 build3752", "FortiGate-80F 8.0.3 build0253"})
ADDED_IDENTITIES = frozenset({("FortiGate-60F", "7.6.9", "3752"), ("FortiGate-80F", "8.0.3", "0253")})


def without_added_builds(value):
    """The result with `tested_versions` as the pinned release listed them; everything else stays compared."""
    if isinstance(value, dict):
        return {key: [item for item in member if item not in ADDED_BUILDS] if key == "tested_versions"
                else without_added_builds(member) for key, member in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(without_added_builds(item) for item in value)
    return value
