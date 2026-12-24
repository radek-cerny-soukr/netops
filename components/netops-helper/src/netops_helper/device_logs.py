"""Helper catalogue reads that return device log text.

Which reads are log reads of the Fortinet products (the ``fortinet`` and ``fortiadc`` rows of the table and the
``fortios_diagnostics`` recipes) is the plugin's; the test of a query against the table and the extraction of the
unparsed log lines from a response are the Core's (``netops_core.disclosure.device_logs``). The table of the other
families and the dispatcher ``strip_log_output`` stay here."""

from functools import cache

from netops_core.disclosure import device_logs as core

from .page_metadata import json_object, strip_page_metadata
from .query_catalog.arista import LOG_WINDOW_QUERIES as EOS_LOG_WINDOW_QUERIES
from .sanitize import redact_log_secrets


_LOG_MESSAGES = frozenset({"log_messages", "log_history"})
# The log queries of the other families; the rows of the Fortinet products are added from the plugin.
_OTHER_LOG_QUERIES = {
    "exos": _LOG_MESSAGES | {"log_warnings", "log_configuration"},
    "fabric_engine": {"log_messages"},
    "cisco_ios": _LOG_MESSAGES | {"log_warnings"},
    "cisco_xe": _LOG_MESSAGES | {"log_warnings"},
    "cisco_nxos": _LOG_MESSAGES,
    "arista_eos": {"log_messages", "log_messages_last", "log_messages_range"},
    "juniper_junos": _LOG_MESSAGES | {"log_interactive_commands"},
    "juniper_junos_els": _LOG_MESSAGES | {"log_interactive_commands"},
    "linux": {"service_logs_recent", "service_status"},
    "ruckus_unleashed": {"events", "events_activities", "client_detail"},
}


def ruckus_profile():
    """The redaction profiles of the Ruckus reads (P/ru/read/ruckus_profile), taken on the first use."""
    from . import plugin_host
    return plugin_host.ru_layer("read.ruckus_profile")


def uses_scoped_ssh_redaction(platform, query):
    return ruckus_profile().uses_scoped_ssh_redaction(platform, query)


@cache
def _log_queries():
    from . import plugin_host
    return {**plugin_host.capability("logs.LOG_QUERIES", "fortinet"), **_OTHER_LOG_QUERIES}


def is_log_query(platform, query):
    return core.is_log_query(_log_queries(), platform, query)


def is_log_recipe(recipe):
    from . import plugin_host
    return plugin_host.plugin_call("logs.is_log_recipe", "fortinet", dict(recipe=recipe))


# The coverage object whose `unparsed_lines_text` lists device log lines that are not in the returned
# text. The log parsers build the list from the capture after `redact_device_log`, like the text itself.
_UNPARSED_LINES_COVERAGE = {
    **{(platform, "log_history"): "log_history"
       for platform in ("exos", "cisco_ios", "cisco_xe", "cisco_nxos")},
    **{("arista_eos", query): "log_summary" for query in EOS_LOG_WINDOW_QUERIES},
}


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
    versioned = structured.get("redaction_version") == ruckus_profile().REDACTION_VERSION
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
        # device text like the output and gets the same treatment.
        result, restore_unparsed = core.strip_unparsed_lines(result, structured, coverage,
                                                             lambda line: redact_log_secrets(line, secrets))
    text = redact_log_secrets(output, secrets)
    stripped, restore_output = strip_page_metadata(result, {"untrusted_device_output": text},
                                                   match={"untrusted_device_output": output})
    if restore_unparsed is None:
        return stripped, restore_output

    def restore(cleaned):
        return restore_unparsed(restore_output(cleaned))

    return stripped, restore
