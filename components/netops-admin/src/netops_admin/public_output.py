"""The public form of an Admin document on output: the CLI, the answers of the MCP tools (also the stored answer of a
submission), the unblock answer and the notification.

Always apply the current redaction rules to stored values before publication. This projection does not
change journal contents or the inputs of plan verification."""
from __future__ import annotations

from netops_admin import family_linux, plugin_host
from netops.redaction import SECRET_CLASS_FIELDS, VAULT_REFERENCE, redact_secret_class_values

SECRET = plugin_host.exports("fortios_redact").SECRET


def public_text(text: str) -> str:
    """``text`` with the values of these secret classes replaced by the placeholder of the public text."""
    return redact_secret_class_values(str(text), SECRET)


def public_value(value) -> str:
    """Describe a mismatch without publishing the stored configuration."""
    if isinstance(value, (str, bytes, tuple, list, dict)):
        return "%s (length %d)" % (type(value).__name__, len(value))
    return type(value).__name__


def _secret_member(name, value) -> bool:
    return (isinstance(name, str) and name.lower().replace("-", "_") in SECRET_CLASS_FIELDS and isinstance(value, str)
            and value not in ("", SECRET) and VAULT_REFERENCE.fullmatch(value) is None)


def project(value):
    """Every string of ``value`` (dicts, lists and tuples at any depth) through public_text, a stored syntax check of
    ifupdown2 without the values of its warnings; a member named routing_key, service_key or activation-code holds the
    placeholder. Keys and other values stay."""
    if isinstance(value, str):
        return public_text(family_linux.network().public_command(value))
    if isinstance(value, dict):
        return {name: SECRET if _secret_member(name, item) else project(item) for name, item in value.items()}
    if isinstance(value, list):
        return [project(item) for item in value]
    if isinstance(value, tuple) and type(value) is tuple:
        return tuple(project(item) for item in value)
    return value


def public_record(document):
    """The one output projection of a document of Admin: the undo envelope stays in the private journal
    (junos_aaa.public_document) and every string goes through public_text."""
    junos_aaa = plugin_host.family_layer("junos", "plan.junos_aaa")
    return project(junos_aaa.public_document(document))


def response(document):
    """Project an Admin response and report that no disclosure allowlist was applied."""
    document = public_record(document)
    if isinstance(document, dict):
        document["strict_layer"] = None
    return document
