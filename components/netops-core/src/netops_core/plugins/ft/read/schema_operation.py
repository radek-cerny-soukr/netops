"""The `schema_read` tool of FortiOS (plugin part): cache key, capture text, the read and its continuation key.

Faithful move of the FortiOS schema units of the Helper engine. The functions are pure; the role keeps its
page cache, lock, audit wrapper and SSH session and passes them through `ops` (a SchemaOps), and the registry
reader of this plugin (schema_read) through `reader` (binding, selectors, verify_status, snapshot, MAX_SNAPSHOT
already bound to the role's inputs and parsers). Refusals of the role (`pagination_unnamed`, `pagination_expired`)
come from `ops` as exceptions to raise.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from typing import Any, Callable

from netops_core import pages
from netops_core import prompt
from netops_core.ssh import OutputLimitError


@dataclass(frozen=True, slots=True, kw_only=True)
class SchemaOps:
    """What the role owns and the schema read needs."""

    ssh_cache_key: Callable      # (auth, platform, query, parameters) -> key
    secret_forms: Callable       # (auth) -> secret strings of the target
    schema_page: Callable        # (text, offset, max_bytes, auth) -> page
    redact_report: Callable      # (report, auth) -> text
    transport_cause: Callable    # (exc) -> code or None
    transport_failure: Callable  # (code, auth) -> dict
    read_from_device: Callable   # (auth, platform, command, *, stdout_consumer=None) -> (rc, text)
    cli_refused: Callable        # (platform, text) -> bool
    bounded_consumer: Callable   # (capture) -> stdout consumer
    load_continuation: Callable  # (key, auth) -> (rc, text) or None
    store_cached: Callable       # (key, rc, text, secrets) -> None
    drop_cached: Callable        # (key) -> None
    unnamed_refusal: Callable    # () -> exception to raise
    expired_refusal: Callable    # () -> exception to raise
    capture_limit: int


def schema_cache_key(auth, library, path, view, vdom, keys, *, ssh_cache_key):
    return ssh_cache_key(auth, "fortinet", "schema_read", {
        "path": path, "view": view, "vdom": json.dumps(vdom), "owners": json.dumps(keys),
        "schema": library.sha256})


def schema_capture_text(captured, auth, *, secret_forms):
    text = captured.decode("utf-8", "replace")
    for value in secret_forms(auth):
        text = text.replace(value, "<REDACTED>")
    return prompt.cleaned(text, "fortinet")


def schema_read(auth, path, view, vdom, owners, offset, max_bytes, content_sha256=None, *, reader, ops):
    offset, max_bytes = pages.validate_pagination(offset, max_bytes)
    if not os.environ.get("NETOPS_SCHEMA_REGISTRY"):
        return {"ok": False, "target": auth.alias, "error_code": "unsupported",
                "reason": "schema_registry_missing",
                "error": "A server-side schema registry is not installed; see docs/tools.md (schema_read)"}
    library = reader.binding(auth)
    keys = [] if owners is None else owners
    reader.selectors(auth, library, path, view, vdom, keys)
    cache_key = schema_cache_key(auth, library, path, view, vdom, keys, ssh_cache_key=ops.ssh_cache_key)
    if offset:
        if not pages.named_snapshot(content_sha256):
            raise ops.unnamed_refusal()
        cached = ops.load_continuation((*cache_key, content_sha256), auth)
        if cached is None:
            raise ops.expired_refusal()
        rc, cleaned = cached
        source = "cached"
    else:
        try:
            rc, status = ops.read_from_device(auth, "fortinet", "get system status")
        except Exception as exc:
            if (code := ops.transport_cause(exc)) is not None:
                return {"ok": False, "target": auth.alias, "platform": "fortinet", "query": "schema_read",
                        **ops.transport_failure(code, auth)}
            raise ValueError("SSH schema identity read failed") from None
        if rc not in (0, None) or ops.cli_refused("fortinet", status):
            raise ValueError("the device refused the identity check")
        current_vdom = reader.verify_status(library, status)
        try:
            captured = bytearray()

            def capture(chunk):
                if len(captured) + len(chunk) > reader.MAX_SNAPSHOT:
                    raise OutputLimitError()
                captured.extend(chunk)

            rc, raw = ops.read_from_device(auth, "fortinet", "show full-configuration",
                                           stdout_consumer=ops.bounded_consumer(capture))
            if captured:
                raw = schema_capture_text(captured, auth, secret_forms=ops.secret_forms)
        except Exception as exc:
            if (code := ops.transport_cause(exc)) is not None:
                return {"ok": False, "target": auth.alias, "platform": "fortinet", "query": "schema_read",
                        **ops.transport_failure(code, auth)}
            raise ValueError("SSH schema snapshot read failed") from None
        if rc not in (0, None) or ops.cli_refused("fortinet", raw):
            raise ValueError("the device refused the schema snapshot")
        report = reader.snapshot(library, raw, path, view, vdom, keys, auth.redaction_secrets, current_vdom=current_vdom)
        cleaned = ops.redact_report(report, auth)
        if len(cleaned.encode("utf-8")) > ops.capture_limit:
            raise ValueError("schema result exceeds its safety cap")
        source = "fresh"
    page = ops.schema_page(cleaned, offset, max_bytes, auth)
    cache_key = (*cache_key, page["content_sha256"])
    if page["next_offset"] is not None:
        if offset == 0:
            ops.store_cached(cache_key, rc, cleaned, auth.redaction_secrets)
    else:
        ops.drop_cached(cache_key)
    return {"ok": True, "target": auth.alias, "platform": "fortinet", "query": "schema_read",
            "schema_sha256": library.sha256, "pagination_source": source, **page}


def schema_continuation_key(auth, arguments, *, reader, ssh_cache_key):
    path, view, vdom = arguments["path"], arguments["view"], arguments["vdom"]
    keys = [] if arguments["owners"] is None else arguments["owners"]
    library = reader.binding(auth)
    reader.selectors(auth, library, path, view, vdom, keys)
    return schema_cache_key(auth, library, path, view, vdom, keys, ssh_cache_key=ssh_cache_key)
