"""Helper catalogue reads that return device log text."""

import json

from .page_metadata import json_object, strip_page_metadata
from .query_catalog.arista import LOG_WINDOW_QUERIES as EOS_LOG_WINDOW_QUERIES
from .ruckus_profile import REDACTION_VERSION as RUCKUS_REDACTION_VERSION, uses_scoped_ssh_redaction
from .sanitize import redact_log_secrets


_LOG_MESSAGES = frozenset({"log_messages", "log_history"})
_SSH_LOG_QUERIES = {
    "extreme_exos": _LOG_MESSAGES | {"log_warnings", "log_configuration"},
    "fabric_engine": {"log_messages"},
    "cisco_ios": _LOG_MESSAGES | {"log_warnings"},
    "cisco_xe": _LOG_MESSAGES | {"log_warnings"},
    "cisco_nxos": _LOG_MESSAGES,
    "arista_eos": {"log_messages", "log_messages_last", "log_messages_range"},
    "juniper_junos": _LOG_MESSAGES | {"log_interactive_commands"},
    "juniper_junos_els": _LOG_MESSAGES | {"log_interactive_commands"},
    "fortinet": {"config_error_log", "crash_log", "ha_history", "sdwan_interface_quality", "sdwan_sla_history",
                 "wifi_events"},
    "fortiadc": {"log_files", "log_list_attack", "log_list_traffic"},
    "linux": {"service_logs_recent", "service_status"},
    "ruckus_unleashed": {"events", "events_activities", "client_detail"},
}


def is_log_query(platform, query):
    return isinstance(platform, str) and isinstance(query, str) and query in _SSH_LOG_QUERIES.get(platform, ())


def is_log_recipe(recipe):
    from .fortiadc_diagnostics import RECIPES

    return isinstance(recipe, str) and (recipe == "logs" or recipe in RECIPES)


# Contract K1: the coverage object whose `unparsed_lines_text` lists device log lines that are not in the returned
# text. The log parsers build the list from the capture after `redact_device_log`, like the text itself.
_UNPARSED_LINES_COVERAGE = {
    **{(platform, "log_history"): "log_history"
       for platform in ("extreme_exos", "cisco_ios", "cisco_xe", "cisco_nxos")},
    **{("arista_eos", query): "log_summary" for query in EOS_LOG_WINDOW_QUERIES},
}


def _strip_unparsed_lines(result, structured, secrets, coverage):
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

    redacted = [redact_log_secrets(line, secrets) for line in lines]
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


def strip_log_output(result, tool, secrets):
    """Keep redacted device logs and version 2 Ruckus text out of generic CLI/JSON redaction.

    Version 2 Ruckus text is the Unleashed `config_read`/`config_diff`/`config_drift` output and the
    scoped `ssh_read` reads (Unleashed `config_settings`, ZoneFlex `wlans` and `snmp`). Apply known secret redaction again
    for this boundary's inventory, including the JSON text representation.
    """
    if tool not in {"config_read", "config_diff", "config_drift", "ssh_read", "fortios_diagnostics"}:
        return result, None
    structured = result.get("structuredContent")
    if not isinstance(structured, dict):
        return result, None
    output = structured.get("untrusted_device_output")
    if not isinstance(output, str):
        return result, None
    platform, query = structured.get("platform"), structured.get("query")
    versioned = structured.get("redaction_version") == RUCKUS_REDACTION_VERSION
    successful = structured.get("ok") is True
    if tool in {"config_read", "config_diff", "config_drift"}:
        if versioned and successful and platform == "ruckus_unleashed":
            text = redact_log_secrets(output, secrets)
            return strip_page_metadata(result, {"untrusted_device_output": text},
                                       match={"untrusted_device_output": output})
        return result, None
    if (tool == "ssh_read" and versioned and (successful or platform == "ruckus_zoneflex")
            and uses_scoped_ssh_redaction(platform, query)):
        # The engine already classified these values before hashing; preserve labels and blank values.
        text = redact_log_secrets(output, secrets)
        return strip_page_metadata(result, {"untrusted_device_output": text},
                                   match={"untrusted_device_output": output})
    if tool == "ssh_read":
        if not is_log_query(platform, query):
            return result, None
    elif not is_log_recipe(structured.get("recipe")):
        return result, None
    restore_unparsed = None
    coverage = _UNPARSED_LINES_COVERAGE.get((platform, query)) if tool == "ssh_read" else None
    if coverage is not None:
        # The log parser builds this list from the redacted capture and stores it with the page labels; it is
        # device text like the output and gets the same treatment (contract K1).
        result, restore_unparsed = _strip_unparsed_lines(result, structured, secrets, coverage)
    text = redact_log_secrets(output, secrets)
    stripped, restore_output = strip_page_metadata(result, {"untrusted_device_output": text},
                                                   match={"untrusted_device_output": output})
    if restore_unparsed is None:
        return stripped, restore_output

    def restore(cleaned):
        return restore_unparsed(restore_output(cleaned))

    return stripped, restore
