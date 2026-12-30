"""Helper catalogue reads that return device log text.

Which reads are log reads of the Fortinet products (the ``fortinet`` and ``fortiadc`` rows of the table and the
``fortios_diagnostics`` recipes) is the plugin's; the test of a query against the table and the extraction of the
unparsed log lines from a response are the Core's (``netops_core.disclosure.device_logs``). The table of the other
families and the dispatcher ``strip_log_output`` stay here."""

from functools import cache

from netops_core.api import Family
from netops_core.registry import layer
from netops_core.disclosure import device_logs as core

from . import deferred
from .page_metadata import json_object, strip_page_metadata
from .sanitize import redact_log_secrets


_LOG_MESSAGES = frozenset({"log_messages", "log_history"})
# The log queries of the other families; the rows of the Fortinet products are added from the plugin.
@deferred.once
def _other_log_queries():
    return {
        **_extreme_logs().log_queries(_LOG_MESSAGES),
        **layer(Family.CISCO, "read.hcfg").device_logs___other_log_queries(_LOG_MESSAGES),
        **layer(Family.ARISTA, "read.hcfg")._OTHER_LOG_QUERIES,
        **layer(Family.JUNIPER, "read.hcfg")._OTHER_LOG_QUERIES(_LOG_MESSAGES),
        **layer(Family.LINUX, "read.log_rules").LOG_QUERIES,
        **_ruckus_logs().LOG_QUERIES,
    }


@deferred.once
def _extreme_logs():
    from . import plugin_host
    return plugin_host.family_layer("exos", "read.log_exos")


def _ruckus_logs():
    """The log and redaction rules of the Ruckus reads, asked of the plugin on use."""
    from . import plugin_host
    return plugin_host.ru_layer("read.logs_ruckus")


def uses_scoped_ssh_redaction(platform, query):
    return _ruckus_logs().ruckus_profile().uses_scoped_ssh_redaction(platform, query)


@cache
def _log_queries():
    from . import plugin_host
    return {**plugin_host.capability("logs.LOG_QUERIES", "fortinet"), **_other_log_queries()}


def is_log_query(platform, query):
    return core.is_log_query(_log_queries(), platform, query)


def is_log_recipe(recipe):
    from . import plugin_host
    return plugin_host.plugin_call("logs.is_log_recipe", "fortinet", dict(recipe=recipe))


# The coverage object whose `unparsed_lines_text` lists device log lines that are not in the returned
# text. The log parsers build the list from the capture after `redact_device_log`, like the text itself.
@deferred.once
def _unparsed_lines_coverage():
    return {
        **_extreme_logs().UNPARSED_LINES_COVERAGE,
        **{(platform, "log_history"): "log_history"
           for platform in layer(Family.CISCO, "read.hcfg").device_logs___unparsed_lines_coverage},
        **layer(Family.ARISTA, "read.hcfg")._UNPARSED_LINES_COVERAGE,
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
    if tool in {"config_read", "config_diff", "config_drift"}:
        if _ruckus_logs().versioned_configuration(structured):
            text = redact_log_secrets(output, secrets)
            return strip_page_metadata(result, {"untrusted_device_output": text},
                                       match={"untrusted_device_output": output})
        return result, None
    if tool == "ssh_read" and _ruckus_logs().versioned_read(structured):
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
    coverage = _unparsed_lines_coverage().get((platform, query)) if tool == "ssh_read" else None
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


__getattr__ = deferred.attributes(__name__, _OTHER_LOG_QUERIES=_other_log_queries, _UNPARSED_LINES_COVERAGE=_unparsed_lines_coverage)
