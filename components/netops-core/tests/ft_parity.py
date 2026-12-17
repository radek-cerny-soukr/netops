"""Canonical form and digest of the outputs that the Fortinet plugin parity tests compare.

The parity tests of the plugin compare its results with values pinned once from the original implementations of
release 1.0.23 (ft_parity_expected.py), so they keep working after an integration removes those originals. A value is
reduced to JSON data by field name, independent of the class that holds it: a dataclass by its fields, a set sorted, a
tuple as a list, a compiled pattern by its source and flags.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path
import re


def canon(value):
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {item.name: canon(getattr(value, item.name)) for item in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {key if isinstance(key, str) else json.dumps(canon(key), sort_keys=True): canon(item)
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [canon(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((canon(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
    if isinstance(value, re.Pattern):
        return {"pattern": value.pattern, "flags": int(value.flags)}
    if isinstance(value, Path):
        return str(value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError("no canonical form for %s" % type(value).__name__)


def digest(value) -> str:
    """SHA-256 of the canonical JSON of a value; a string is hashed as its UTF-8 text."""
    if isinstance(value, str):
        return hashlib.sha256(value.encode("utf-8")).hexdigest()
    data = json.dumps(canon(value), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def rule_ids(findings) -> list:
    return [finding.rule_id for finding in findings]
