"""Pages of device text and of the schema document, shared by the read paths (audit and disclosure).

Faithful transfer of the page helpers of the Helper engine. Besides the standard library only the one
definition of the secret forms (`disclosure_channels.secret_forms`) is imported; the
rules of the response layers (proxy and worker) are passed in by the caller as ``cleaned``, ``redact_response``
and ``record_redacted``, so this module does not know a role and does not apply a rule of its own.
Errors are the ``ValueError`` the engine raises.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Callable, Iterable
from typing import Any

from .disclosure_channels import secret_forms

# A page of the schema document that is not the last ends after a comma between JSON members or
# elements, so the next page starts at a key or a value. Try at most this many such ends.
SCHEMA_PAGE_CUT_TRIES = 16
_JSON_STRING_OR_COMMA = re.compile(r'"(?:[^"\\]|\\.)*"|"|,')


def bounded_int(value: object, name: str, minimum: int, maximum: int) -> int:
    if (
        isinstance(value, bool) or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def bounded_timeout(
    value: object, name: str, minimum: float, maximum: float,
) -> float | int:
    if (
        isinstance(value, bool) or not isinstance(value, (int, float))
        or not math.isfinite(value) or not minimum <= value <= maximum
    ):
        raise ValueError(f"{name} must be a finite number between {minimum} and {maximum}")
    return value


def validate_pagination(offset: object, max_bytes: object) -> tuple[int, int]:
    return (
        bounded_int(offset, "offset", 0, 8_000_000),
        bounded_int(max_bytes, "max_bytes", 1_000, 48_000),
    )


def page_text(text: str, offset: int, max_bytes: int, whole_lines: bool = False,
              record_lines: bool = False) -> dict[str, Any]:
    """One page of text; with whole_lines a page that is not the last ends after its last newline, if it has one.

    record_lines is for text whose every line is one JSON record: the page then holds only whole lines. An offset
    inside a line or a line that does not fit in max_bytes is refused instead of cutting the record.
    """
    raw = text.encode("utf-8")
    offset, max_bytes = validate_pagination(offset, max_bytes)
    if offset < 0 or offset > len(raw):
        raise ValueError("offset is outside the output")
    try:
        raw[:offset].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("offset is not a UTF-8 boundary; use next_offset") from exc
    if record_lines and offset and raw[offset - 1:offset] != b"\n":
        raise ValueError("offset is not a record boundary; use next_offset")
    end = min(offset + max_bytes, len(raw))
    while end > offset and end < len(raw) and raw[end] & 0xC0 == 0x80:
        end -= 1
    if (whole_lines or record_lines) and end < len(raw):
        newline = raw.rfind(b"\n", offset, end)
        if newline >= 0:
            end = newline + 1
        elif record_lines:
            raise ValueError(f"the record at offset {offset} is longer than max_bytes; raise max_bytes")
    page = raw[offset:end].decode("utf-8")
    return {
        "total_bytes": len(raw),
        "offset": offset,
        "returned_bytes": end - offset,
        "next_offset": end if end < len(raw) else None,
        "complete": end == len(raw),
        "content_sha256": hashlib.sha256(raw).hexdigest(),
        "untrusted_device_output": page,
    }


def redact_output(
    output: str, redaction_secrets: Iterable[str], extra_secrets: Iterable[str] = (), *,
    redact_response: Callable[[str, tuple[str, ...]], str],
    record_redacted: Callable[[str], object],
) -> str:
    """Canonical SSH text: the bytes the client receives, hashed and paged by the caller.

    The proxy and worker redact the response again with their own rules. Applying every
    layer here, until none changes the text, keeps hash, offsets and sizes true for the
    final response; the worker withholds a page that a later layer still alters.
    """
    cleaned = redact_response(output, secret_forms((*redaction_secrets, *extra_secrets), line_endings=True))
    # A derived tool in the strict mode does not show a cleaned text unless its read is known to be visible.
    record_redacted(cleaned)
    return cleaned


def schema_page(text: str, offset: int, max_bytes: int,
                cleaned: Callable[[str], str]) -> dict[str, Any]:
    """A page of the schema document that the response layers of proxy and worker leave unchanged.

    ``cleaned`` is the text as those layers leave it. They judge a page as text and a whole document as JSON; the
    document is stable as text, so a whole document that they would change as JSON goes in more than one page. A
    page that is not the last ends after the last comma outside a string before the first byte the layers would
    change, so neither this page ends nor the next one starts inside a key, a value or a marker.
    The document and its hash stay independent of max_bytes. The worker remains the final guard
    if no stable page fits (including an arbitrary caller offset).
    """
    page = page_text(text, offset, max_bytes)
    fragment = page["untrusted_device_output"]
    whole = offset == 0 and page["complete"]
    if page["complete"] and not whole:
        return page
    result = cleaned(fragment)
    if whole and result == fragment:
        return page
    limit = 0
    for cleaned_character, original_character in zip(result, fragment):
        if cleaned_character != original_character:
            break
        limit += 1
    commas = []
    for match in _JSON_STRING_OR_COMMA.finditer(fragment):
        if match.end() > limit or match.group() == '"':
            break  # past the first change, or a string that continues on the next page
        if match.group() == ",":
            commas.append(match.end())
    for end in reversed(commas[-SCHEMA_PAGE_CUT_TRIES:]):
        shorter = fragment[:end]
        if cleaned(shorter) == shorter:
            stop = offset + len(shorter.encode("utf-8"))
            return {**page, "returned_bytes": stop - offset, "next_offset": stop,
                    "complete": False, "untrusted_device_output": shorter}
    return page


def named_snapshot(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None
