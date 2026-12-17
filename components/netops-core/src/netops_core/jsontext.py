"""Unique JSON objects with separate text and byte input diagnostics."""

from __future__ import annotations

import json

DUPLICATE_KEY = "repeats a key within one JSON object"
NOT_JSON = "is not UTF-8 JSON"
TOO_DEEP = "is nested too deeply"
SURROGATE = "holds an unpaired surrogate escape"


class JsonError(ValueError):
    pass


class JsonRefused(ValueError):
    def __init__(self, why):
        super().__init__(why)
        self.why = why


def _unique(pairs, *, show_key=True) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            if not show_key:
                raise JsonRefused(DUPLICATE_KEY)
            raise JsonError("duplicate key %s" % json.dumps(key)[:80])
        result[key] = value
    return result


def decode(text: str, *, show_key=True):
    """Leave codec errors to the caller for field-specific diagnostics."""
    document = json.loads(text, object_pairs_hook=lambda pairs: _unique(pairs, show_key=show_key))
    json.dumps(document, ensure_ascii=False).encode("utf-8")
    return document


def loads(text: str):
    try:
        return decode(text)
    except RecursionError:
        raise JsonError("nesting is too deep") from None
    except UnicodeEncodeError:
        raise JsonError("a string holds an unpaired surrogate escape") from None


def parse(raw: bytes):
    """Return a document or a reason that does not include input text."""
    try:
        return decode(raw.decode("utf-8"), show_key=False)
    except JsonRefused:
        raise
    except UnicodeEncodeError:
        raise JsonRefused(SURROGATE) from None
    except RecursionError:
        raise JsonRefused(TOO_DEEP) from None
    except ValueError:
        raise JsonRefused(NOT_JSON) from None
