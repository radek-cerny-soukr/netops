"""Independent released redaction oracles, projected onto the secret classes."""
from __future__ import annotations

from pathlib import Path
import json
import re
import runpy

from netops.redaction_spans import _JSON_STRING

import release_1_0_8_chain as released_helper
import release_14c6a5a_chain as released_chain

_ALLOWLIST = runpy.run_path(str(Path(__file__).resolve().parents[4] / "tests/v1/fixtures/secret_floor_allowlist.py"))
floor_exemption = _ALLOWLIST["floor_exemption"]
secret_position = _ALLOWLIST["required_secret_at"]
released_chain.bind_layers()


def independent_json_lines(text: str) -> list[str]:
    """Keep distinct canaries in the complete capture and its independent line copies."""
    present = set(re.findall(r"[\u4e00-\u9fff]", text))
    available = (chr(code) for code in range(0x4E00, 0xA000) if chr(code) not in present)
    return text.translate(str.maketrans(dict(zip(sorted(present), available)))).split("\n")


def secret_floor(text: str, hidden, secrets=()) -> set:
    """Keep the released hidden characters that occur in a classified or known secret."""
    wanted = set(hidden)
    if not wanted:
        return set()
    if text.lstrip().startswith(("{", "[")):
        try:
            json.loads(text)
        except ValueError:
            pass
        else:
            # Classify decoded values in their actual CLI context, including escaped line breaks and nested JSON.
            return set().union(*(secret_floor(json.loads(token.group()), wanted, secrets)
                                 for token in _JSON_STRING.finditer(text)
                                 if wanted.intersection(token.group())))
    known = set()
    for secret in secrets:
        if secret:
            start = text.find(secret)
            while start >= 0:
                known.update(range(start, start + len(secret)))
                start = text.find(secret, start + len(secret))
    return {char for position, char in enumerate(text)
            if char in wanted and (position in known or secret_position(text, position))}


def response_reference(text: str, secrets=()):
    """The complete frozen 1.0.8 chain, or None if that chain withholds the output."""
    try:
        return released_chain.redact_response(text, secrets, credentials=released_helper._redact_credentials)
    except ValueError:
        return None


def response_floor(text: str, secrets=()) -> set:
    reference = response_reference(text, secrets)
    return secret_floor(text, set(text) if reference is None else set(text) - set(reference), secrets)


def helper_floor(text: str, secrets=()) -> set:
    reference = released_helper.redact_1_0_8(text, secrets)
    return secret_floor(text, set(text) - set(reference), secrets)
