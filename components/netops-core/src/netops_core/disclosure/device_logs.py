"""Device log reads of the Helper in the response redaction: the pure part of ``netops_helper.device_logs`` (1.0.23).

The role keeps the table of its log queries (``_SSH_LOG_QUERIES``, the Ruckus and Arista rules), the dispatcher
``strip_log_output`` and the secret redaction; they are passed in as arguments.  The Fortinet rows of the table and
the recipe test are in ``netops_core.plugins.ft.disclosure.logs``.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Mapping

from ..tools import json_object


def is_log_query(queries: Mapping[str, Any], platform: Any, query: Any) -> bool:
    """Whether ``query`` of ``platform`` is a log query of the role's table ``queries`` (platform → query names)."""
    return isinstance(platform, str) and isinstance(query, str) and query in queries.get(platform, ())


def strip_unparsed_lines(result: dict, structured: dict, coverage: str, redact: Callable[[str], str]):
    """Take the ``unparsed_lines_text`` of the coverage object out of the result (structured content and every JSON
    text item that carries the same lines) and return ``(stripped, restore)``; ``restore(cleaned)`` puts the lines back,
    redacted by ``redact`` (one line to one line). ``(result, None)`` when there are no such lines."""
    def unparsed_lines(document):
        history = document.get(coverage) if isinstance(document, dict) else None
        return history.get("unparsed_lines_text") if isinstance(history, dict) else None

    lines = unparsed_lines(structured)
    if not isinstance(lines, list) or not lines or not all(isinstance(line, str) for line in lines):
        return result, None

    def replace_lines(document, replacement):
        return {**document, coverage: {**document[coverage], "unparsed_lines_text": replacement}}

    def encode(item, document):
        return {**item, "text": json.dumps(document, separators=(",", ":"), ensure_ascii=item["text"].isascii())}

    redacted = [redact(line) for line in lines]
    stripped = {**result, "structuredContent": replace_lines(structured, [])}
    text_indices = []
    content = result.get("content")
    if isinstance(content, list):
        stripped["content"] = content.copy()
        for index, item in enumerate(content):
            if not isinstance(item, dict) or item.get("type") != "text" or not isinstance(item.get("text"), str):
                continue
            document = json_object(item["text"])
            if document is None or any(document.get(key) != structured[key]
                                       for key in ("platform", "query", "untrusted_device_output")):
                continue
            if unparsed_lines(document) == lines:
                stripped["content"][index] = encode(item, replace_lines(document, []))
                text_indices.append(index)

    def restore(cleaned):
        document = cleaned.get("structuredContent")
        if unparsed_lines(document) == []:
            cleaned["structuredContent"] = replace_lines(document, redacted)
        content = cleaned.get("content")
        if not isinstance(content, list):
            return cleaned
        for index in text_indices:
            if index >= len(content) or not isinstance(content[index], dict):
                continue
            item = content[index]
            if not isinstance(item.get("text"), str):
                continue
            document = json_object(item["text"])
            if unparsed_lines(document) == []:
                content[index] = encode(item, replace_lines(document, redacted))
        return cleaned

    return stripped, restore
