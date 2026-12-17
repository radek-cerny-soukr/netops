"""The public projection of a stored document: every string through the value rules of the secret classes, with the
placeholder of the caller (Core home, 1.0.24; the logic is that of netops_admin.public_output of 1.0.23).

Always apply the current redaction rules to stored values before publication. The projection does not change the
stored document, a journal or the inputs of plan verification. The role keeps its own placeholder and its own part of
the document (Admin: the undo envelope of the private journal and ``strict_layer`` of a response).
"""
from __future__ import annotations

from .redaction import SECRET_CLASS_FIELDS, VAULT_REFERENCE, redact_secret_class_values


def public_text(text, mask: str) -> str:
    """``text`` with the values of the secret classes (redaction.SECRET_CLASS_CANDIDATES) replaced by ``mask``."""
    return redact_secret_class_values(str(text), mask)


def public_value(value, mask: str) -> str:
    """Describe a mismatch without publishing the stored configuration."""
    if isinstance(value, (str, bytes, tuple, list, dict)):
        return "%s (length %d)" % (type(value).__name__, len(value))
    return type(value).__name__


def secret_member(name, value, mask: str) -> bool:
    """Whether the member ``name`` of a JSON object holds a value of a secret class (routing_key, service_key,
    activation-code): a non-empty string that is neither ``mask`` nor a vault reference."""
    return (isinstance(name, str) and name.lower().replace("-", "_") in SECRET_CLASS_FIELDS and isinstance(value, str)
            and value not in ("", mask) and VAULT_REFERENCE.fullmatch(value) is None)


def project(value, mask: str):
    """Every string of ``value`` (dicts, lists and tuples at any depth) through public_text; a member that
    secret_member names holds ``mask``. Keys and other values stay."""
    if isinstance(value, str):
        return public_text(value, mask)
    if isinstance(value, dict):
        return {name: mask if secret_member(name, item, mask) else project(item, mask) for name, item in value.items()}
    if isinstance(value, list):
        return [project(item, mask) for item in value]
    if isinstance(value, tuple) and type(value) is tuple:
        return tuple(project(item, mask) for item in value)
    return value
