"""Reference results for the tests of the Core modules that were carried over from the Helper (1.0.23 behaviour).

The JSON files under `fixtures/k_parity` capture the original Helper results for the test inputs.
Core tests can compare against these results after the implementation moves out of the role.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "k_parity"


def as_recorded(value, current, recorded):
    """A current result in the naming of its 1.0.23 recording: the profile and platform fields that carry the current
    profile name carry the recorded one (only the ID moved, xt-id; every other value is compared as it is)."""
    if current == recorded:
        return value
    if isinstance(value, dict):
        return {key: recorded if key in ("profile", "platform") and item == current else as_recorded(item, current,
                                                                                                       recorded)
                for key, item in value.items()}
    if isinstance(value, list):
        return [as_recorded(item, current, recorded) for item in value]
    if isinstance(value, tuple):
        return tuple(as_recorded(item, current, recorded) for item in value)
    return value


def current_profile(name):
    """The current Helper profile of a profile name recorded in 1.0.23 (extreme_exos -> exos since 1.0.25, xt-id): the
    recordings stay byte for byte, the reader normalizes through the one platform table."""
    from netops_core.platforms import HELPER_CATALOGS
    return HELPER_CATALOGS.get(name, name) if isinstance(name, str) else name


def load(name: str):
    return json.loads((FIXTURES / (name + ".json")).read_text(encoding="utf-8"))


def enc(value):
    """A JSON-safe form of a test value; `dec` restores it."""
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, bytes):
        return {"$": "bytes", "v": value.hex()}
    if isinstance(value, float):
        return {"$": "float", "v": repr(value)}
    if isinstance(value, int):
        return value
    if isinstance(value, tuple):
        return {"$": "tuple", "v": [enc(item) for item in value]}
    if isinstance(value, (set, frozenset)):
        return {"$": "set", "v": sorted((enc(item) for item in value), key=repr)}
    if isinstance(value, list):
        return [enc(item) for item in value]
    if isinstance(value, dict):
        return {"$": "dict", "v": [[enc(key), enc(item)] for key, item in value.items()]}
    raise TypeError(type(value).__name__)


def dec(value):
    if isinstance(value, list):
        return [dec(item) for item in value]
    if isinstance(value, dict) and "$" in value:
        kind, raw = value["$"], value["v"]
        if kind == "bytes":
            return bytes.fromhex(raw)
        if kind == "float":
            return float(raw)
        if kind == "tuple":
            return tuple(dec(item) for item in raw)
        if kind == "set":
            return frozenset(dec(item) for item in raw)
        if kind == "dict":
            return {dec(key): dec(item) for key, item in raw}
    return value


def digest(value) -> str:
    """The SHA-256 of the canonical JSON of a result (large results are pinned by digest)."""
    return hashlib.sha256(json.dumps(enc(value), sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def plain(value):
    """The JSON form of a result (tuples become lists, sets sorted lists); the capture time, which differs between two
    calls, is blanked at any depth."""
    def scrub(item):
        if isinstance(item, dict):
            return {key: (None if key == "captured_at" else scrub(child)) for key, child in item.items()}
        if isinstance(item, (list, tuple)):
            return [scrub(child) for child in item]
        return item
    return json.loads(json.dumps(scrub(value), default=lambda v: sorted(v, key=repr) if isinstance(v, (set, frozenset)) else repr(v)))


def outcome(function, *args, **kwargs):
    """The value, or the refusal itself (type name and text) - both are part of the behaviour; in JSON form."""
    try:
        return ["value", plain(function(*args, **kwargs))]
    except Exception as error:  # noqa: BLE001
        return ["error", type(error).__name__, str(error)]


def bits(flags) -> str:
    return "".join("1" if flag else "0" for flag in flags)
