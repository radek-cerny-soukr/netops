"""Publish the typed projection of the Fabric Engine configuration snapshot (redaction version 2).

Every configuration line is published: commands and contexts with their path and arguments, lines that the Core
grammar does not type with their text, and comments and section headings. Only the values of the secret classes are
masked, by the VOSS dialect rules of ``secret_syntax.voss`` (docs/security/secret-classes.md); VRF, route-map,
logical IS-IS and port-selector names, I-SID names, servers, routes, router IDs, neighbors and the IS-IS system ID
are returned unchanged.
"""

from __future__ import annotations

import json
import re

from netops_core.fabric_engine_config import parse_config
from netops_core.secret_classes import SECRET_CLASS_REDACTION_VERSION

from .secret_syntax import voss

REDACTION_VERSION = SECRET_CLASS_REDACTION_VERSION
_COMMENT = re.compile(r"[ \t]*[#!]")


def _path(entry):
    return [{"kind": part.kind, "key": part.key} for part in entry.path]


def project(output, query, *, transport_complete):
    """Return JSON Lines and coverage for the published projection."""
    if isinstance(output, bytes):
        output = output.decode("utf-8", errors="replace")
    # Mask before parsing: a value is masked once, on its line, and multi-line PEM bodies are masked too.
    text = voss.mask_text(output)
    snapshot = parse_config(text, origin="running", scope="module" if query == "snapshot_vlan" else "full",
                            transport_complete=transport_complete)
    records = []
    typed = 0
    for entry in snapshot.entries:
        if entry.kind == "unparsed" or entry.verb is None:
            records.append({"line": entry.line, "kind": "unparsed", "path": _path(entry), "text": entry.text})
            continue
        typed += 1
        records.append({"line": entry.line, "kind": entry.kind, "path": _path(entry), "command": entry.verb,
                        "arguments": list(entry.arguments)})
    lines = text.split("\n")
    for number, raw in enumerate(lines, 1):
        line = raw.strip(" \t\r")
        if line and _COMMENT.match(line):
            records.append({"line": number, "kind": "comment", "path": [], "text": line})
    records.sort(key=lambda record: record["line"])
    masked = sum(before != after for before, after in zip(output.split("\n"), lines))
    coverage = {"complete": snapshot.complete, "scope": snapshot.scope, "origin": snapshot.origin,
                "parsed_records": typed, "unparsed_lines": len(records) - typed - sum(
                    record["kind"] == "comment" for record in records),
                "masked_lines": masked, "framing_issues": list(snapshot.issues),
                "redaction_version": REDACTION_VERSION}
    return "".join(json.dumps(record, sort_keys=True) + "\n" for record in records), coverage
