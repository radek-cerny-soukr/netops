"""Results and read arguments from 1.0.23, with sanitization patterns from the pre-integration tree."""
import hashlib
import json
from pathlib import Path
import re


def encode(value):
    if isinstance(value, re.Pattern):
        return [value.pattern, value.flags]
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    raise TypeError(type(value))


def check_release(case, value):
    pins = json.loads((Path(__file__).parent / "fixtures/helper_1_0_23.json").read_text())
    digest = hashlib.sha256(json.dumps(value, sort_keys=True, default=encode).encode()).hexdigest()
    assert digest == pins[case], case


def global_reads(code):
    """Include nested functions and comprehensions, but not attribute lookup names."""
    import dis
    import types
    for instruction in dis.get_instructions(code):
        if instruction.opname in {"LOAD_GLOBAL", "LOAD_NAME"}:
            yield instruction.argval
    for constant in code.co_consts:
        if isinstance(constant, types.CodeType):
            yield from global_reads(constant)


def check_globals(role, core, names):
    import builtins
    import types

    for name in names:
        function = getattr(core, name)
        if not isinstance(function, types.FunctionType):
            continue
        for key in set(global_reads(function.__code__)):
            if key not in vars(core) and hasattr(builtins, key):
                continue
            assert key in vars(core) and key in vars(role), (name, key)
            ours, theirs = vars(role)[key], vars(core)[key]
            if key == "_spans":
                # The product exposes Core spans through a module of re-exports.
                assert ours.Marked is theirs.Marked and ours.edits is theirs.edits
            elif isinstance(theirs, re.Pattern):
                assert (ours.pattern, ours.flags) == (theirs.pattern, theirs.flags)
            elif isinstance(theirs, str):
                assert ours == theirs
            else:
                assert ours is theirs, (name, key)


# Builds the FortiOS triage was qualified on after the release that wrote the pins.
ADDED_BUILDS = frozenset({"FortiGate-60F 7.6.9 build3752", "FortiGate-80F 8.0.3 build0253"})


def without_added_builds(value):
    """The result with `tested_versions` as the pinned release listed them; everything else stays compared."""
    if isinstance(value, dict):
        return {key: [item for item in member if item not in ADDED_BUILDS] if key == "tested_versions"
                else without_added_builds(member) for key, member in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(without_added_builds(item) for item in value)
    return value
