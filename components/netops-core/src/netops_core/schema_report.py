"""Redaction of the schema report: JSON values are masked before serialization (audit and disclosure).

Faithful transfer of ``_redact_schema_report`` of the Helper engine. The rules of the response layers (the text
rule, the structured rules of the product, the proxy sanitizer and the JSON check of a page) are passed in as
``SchemaRules``; it applies no rule of its own. The JSON variants of a secret come from `disclosure_channels.json_forms`.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import registry
from .api import Family
from .disclosure_channels import json_forms

SCHEMA_REDACTION_UNVERIFIED = "schema redaction could not be verified; report withheld"
# Rounds of the response redaction until it changes nothing more; it settles in one or two.
RESPONSE_ROUNDS = 8


@dataclass(frozen=True)
class SchemaRules:
    """The rules of the response layers: sanitize.redact, netops.redaction.redact, the proxy sanitizers,
    page_metadata.json_object and the engine's refusal (a ``ValueError`` carrying the fixed machine code)."""

    text_redact: Callable[..., Any]
    product_redact: Callable[..., Any]
    sanitize_object: Callable[..., Any]
    sanitize_text: Callable[..., Any]
    json_object: Callable[..., Any]
    refuse: Callable[[str], Exception]


def redact_schema_report(report: Any, redaction_secrets: Any, rules: SchemaRules) -> str:
    """Redact JSON values before serialization; text rules never edit JSON punctuation.

    Probe both the structured and textual rules so suffix labels (e.g. fortitoken),
    containers under secret keys, numeric credentials and nested JSON strings get
    at least the protection of every response layer. Only values are masked: a leaf
    that the rules change is published as the rules leave it (they mask the value of a
    secret, not the rest of the string), the value under a sensitive key is one marker
    while the key stays, and a `show` line keeps its label where the rules allow it.
    A leaf that the rules do not settle is masked as a whole.

    The known secrets are prepared once. A string that holds no form of any of them
    and cannot hide one behind a JSON escape or a nested document is judged by the
    secret-free rules alone, which is the same verdict because those rules apply a
    known secret only by replacing it as a substring; the verdict is remembered per
    distinct string. Anything else takes the complete check with every secret.
    """
    redact, product_redact = rules.text_redact, rules.product_redact
    sanitize_object, sanitize_text, json_object = rules.sanitize_object, rules.sanitize_text, rules.json_object

    secrets = redaction_secrets
    known = tuple(secret for secret in secrets if secret)
    # The JSON variants come from the one generator of the disclosure channels. The length policy stays that of the
    # schema: every non-empty secret counts, also one shorter than the three bytes `secret_forms` requires.
    forms = tuple(dict.fromkeys(form for secret in known for form in json_forms(secret)))
    marker = "[REDACTED]"

    def exact(value: Any, secrets_=secrets) -> bool:
        if value is None or isinstance(value, (bool, int, float)):
            encoded = json.dumps(value, ensure_ascii=False)
            if any(secret and secret in encoded for secret in secrets_):
                return True
        return (sanitize_object(value, secrets_) != value
                or product_redact(value, secrets_)[0] != value
                or isinstance(value, str) and redact(value, secrets_) != value)

    plain_verdicts: dict[str, bool] = {}
    text_verdicts: dict[str, bool] = {}
    key_verdicts: dict[str, bool] = {}
    cleaned_text: dict[str, str] = {}
    risky = False  # a string that may hold a secret behind an escape or in a nested document

    def settled(text: str) -> bool:
        """The response layers leave this string unchanged also as a JSON value of the report (escaped)."""
        if any(form in text for form in forms):
            return False
        encoded = json.dumps(text, ensure_ascii=False)
        probe = encoded + "#"
        return (product_redact(sanitize_object(encoded, secrets), secrets)[0] == encoded and
                product_redact(sanitize_object(probe, secrets), secrets)[0] == probe and
                redact(text, secrets) == text)

    def clean(value: str) -> str:
        """The string as every response layer leaves it (the value of a secret masked, the rest kept), until none
        changes it; a marker if it does not settle or would still change inside the JSON report."""
        result = cleaned_text.get(value)
        if result is None:
            result, current = marker, value
            for _ in range(RESPONSE_ROUNDS):
                following = product_redact(sanitize_object(redact(current, secrets), secrets), secrets)[0]
                if following == current:
                    if type(current) is str and settled(current):
                        result = current
                    break
                current = following
            cleaned_text[value] = result
        return result


    def plain(value: str) -> bool:
        verdict = plain_verdicts.get(value)
        if verdict is None:
            verdict = plain_verdicts[value] = exact(value, ())
        return verdict

    def hidden(value: Any) -> bool:
        nonlocal risky
        if type(value) is str:
            verdict = text_verdicts.get(value)
            if verdict is None:
                nested = "\\" in value or value.lstrip()[:1] in ("{", "[")
                risky = risky or nested
                if nested or any(form in value for form in forms):
                    verdict = exact(value)
                else:
                    verdict = plain(value)
                text_verdicts[value] = verdict
            return verdict
        if value is None or isinstance(value, (bool, int, float)):
            encoded = json.dumps(value, ensure_ascii=False)
            return any(secret in encoded for secret in known)
        return exact(value)

    def sensitive_key(key: Any) -> bool:
        if type(key) is str and key in key_verdicts:
            return key_verdicts[key]
        probe = {key: "netops-probe-value"}
        encoded = json.dumps(probe, ensure_ascii=False, separators=(",", ":"))
        verdict = exact(probe, ()) or exact(encoded, ()) or sanitize_text(encoded) != encoded
        if type(key) is str:
            key_verdicts[key] = verdict
        return verdict

    def show_text(attributes: Any) -> str:
        """The `show` lines of schema_read.snapshot, built from the redacted attributes.

        A line the rules still change, such as `set password "[REDACTED]"`, is published as the rules
        leave it, so its label stays; anything unexpected hides the whole text.
        """
        if not isinstance(attributes, dict) or any(type(name) is not str for name in attributes):
            return marker
        commands = registry.layer(Family.FORTINET, "read.schema_command")
        lines = []
        for name, values in sorted(attributes.items()):
            parts = values if isinstance(values, list) else [values]
            if not all(type(part) is str for part in parts):
                return marker
            line = commands.attribute_line(name, parts)
            lines.append(clean(line) if hidden(line) else line)
        text = "\n".join(lines)
        if not hidden(text) and settled(text):
            return text
        # A line that is unchanged alone can still change next to another one: mark the lines that changed.
        lines = [marker if hidden(line) or not settled(line) else line for line in lines]
        text = "\n".join(lines)
        return text if not hidden(text) and settled(text) else marker

    def walk(value: Any) -> Any:
        if isinstance(value, dict):
            result = {}
            for index, (key, child) in enumerate(value.items()):
                # A secret in a key must not survive either. Avoid merging redacted keys.
                key_hidden = hidden(key)
                name = f"[REDACTED_FIELD_{index}]" if key_hidden else key
                if name in result:
                    raise ValueError("schema redaction produced ambiguous field names")
                # The value under a sensitive key is one marker, as the proxy writes it; the key stays.
                result[name] = marker if key_hidden or sensitive_key(key) else walk(child)
            if "show" in value and "attributes" in value and result.get("attributes") != value["attributes"]:
                # Do not retain a second, textual copy of a structurally hidden attribute.
                result["show"] = show_text(result.get("attributes"))
            return result
        if isinstance(value, (list, tuple)):
            return [walk(child) for child in value]
        if not hidden(value):
            return value
        return clean(value) if type(value) is str else marker

    encoded = json.dumps(walk(report), ensure_ascii=False, separators=(",", ":"))
    # A known string can span JSON punctuation between leaves. Never let paging
    # turn that otherwise detectable occurrence into two invisible fragments.
    if any(form in encoded for form in forms):
        raise rules.refuse(SCHEMA_REDACTION_UNVERIFIED)
    # No form of a secret occurs in the document, so the response rules, which apply a
    # known secret only by substring, can only differ through an escape or a nested
    # document; without such a string the secret-free pass gives the same verdict.
    # The document is what the client receives: proxy and worker, in their order, until
    # they change nothing (a value under a sensitive key becomes their marker). They see
    # the whole document as JSON and a page of it as text; a printable trailing marker
    # keeps the whole document from parsing without being removed by terminal sanitization.
    final = secrets if risky else ()

    def as_text(document: str) -> str | None:
        cleaned = product_redact(sanitize_object(document + "#", final), final)[0]
        return cleaned[:-1] if cleaned.endswith("#") else None

    for _ in range(RESPONSE_ROUNDS):
        cleaned = as_text(product_redact(sanitize_object(encoded, final), final)[0])
        if cleaned is None:
            break
        if cleaned == encoded:
            if json_object(encoded) is None:
                break
            return encoded
        encoded = cleaned
    raise rules.refuse(SCHEMA_REDACTION_UNVERIFIED)
