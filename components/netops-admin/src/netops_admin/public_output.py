"""The public form of an Admin document on output: the CLI, the answers of the MCP tools (also the stored answer of a
submission), the unblock answer and the notification.

A journal record or a plan of Admin 1.0.18 holds in plain text the values that the value rules of 1.0.19 mask and those
of 1.0.18 published: the token in the path of an incoming webhook URL, the JSON integration keys routing_key and
service_key and the FortiToken activation code (docs/security/redaction-versions.md, rule 4). The journal keeps them
until its retention ends; it is never rewritten, since plan_sha256 binds the stored plan. Every output projects them
here when it reads the journal, with the rules of Core that the gateway applies too (netops.redaction
.redact_secret_class_values) and the placeholder of the FortiOS public text. The engine reads the stored plan as it is
(_read_plan, verify, recover, the undo and the comparison with Public.released), never this projection.

A document of Admin 1.0.19 holds no such value (the planner refuses it, fortios_redact.plan_refusal), so the projection
leaves it as it is."""
from __future__ import annotations

from netops.redaction import SECRET_CLASS_FIELDS, VAULT_REFERENCE, redact_secret_class_values
from netops_admin import junos_aaa
from netops_admin.fortios_redact import SECRET


def public_text(text: str) -> str:
    """``text`` with the values of these secret classes replaced by the placeholder of the public text."""
    return redact_secret_class_values(str(text), SECRET)


def public_value(value) -> str:
    """The repr of a stored value for a diagnostic (engine.verify: "<attribute>: expected …, found …")."""
    return public_text(repr(value))


def _secret_member(name, value) -> bool:
    return (isinstance(name, str) and name.lower().replace("-", "_") in SECRET_CLASS_FIELDS and isinstance(value, str)
            and value not in ("", SECRET) and VAULT_REFERENCE.fullmatch(value) is None)


def project(value):
    """Every string of ``value`` (dicts, lists and tuples at any depth) through public_text; a member named
    routing_key, service_key or activation-code holds the placeholder. Keys and other values stay."""
    if isinstance(value, str):
        return public_text(value)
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
    return project(junos_aaa.public_document(document))


def response(document):
    """Project an Admin response and report that no disclosure allowlist was applied."""
    document = public_record(document)
    if isinstance(document, dict):
        document["strict_layer"] = None
    return document
