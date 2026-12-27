"""Junos in the transport of the Helper engine: traceroute, refusals of the CLI, identity evidence and access.

The shared order of a read is in engine.py, which hands over what a function needs of it; `platform` is the catalogue
name and `holder` the read scope of the call or None."""

from __future__ import annotations

import re

from .family_junos_config_rules import PLATFORMS as PROFILES

# The platforms that take the output of the fixed configuration capture as a stream.
CAPTURE_PLATFORMS = PROFILES

_JUNOS_REFUSAL = re.compile(
    r"(?m)^[ \t]*error: (?:syntax error, expecting <command>: [^\r\n]*+"
    r"|unknown command: [^\r\n]*+|permission denied: [^\r\n]*+"
    r"|the [a-z0-9-]+ subsystem is not running"
    r"|device [a-z0-9./:-]+ not found"
    # junos routing: an unknown routing instance in `show route table <ri>.inet.0` / `show arp vpn <ri>`.
    r"|No routing tables matching specification\.|Named Route table not found\.)[ \t]*\r?$"
)


def trace_timeout(traceroute: bool, stream_options: dict, timeout: float, *, trace_seconds: float) -> float:
    """The time limit of a command; a traceroute gets its own and keeps the client log apart."""
    if traceroute:
        stream_options["separate_client_log"] = True
        return trace_seconds
    return timeout


def trace_text(traceroute: bool, text: str, stderr: bytes) -> str:
    if traceroute and stderr:
        # Junos writes the trace header and diagnostics to stderr.
        header = stderr.decode("utf-8", "replace")
        return header.rstrip("\r\n") + "\n" + text if text else header
    return text


def confirm_identity(platform: str, command: str, holder, rc, status: str, *, refusal, clock, parse_identity) -> None:
    """Check and keep what a read needs of the confirmed identity; `clock()` reads the device time for a log read."""
    if holder is None:
        return
    if source := holder.get("junos_non_els_source"):
        from .junos_non_els import matches_identity
        if not matches_identity(source, parse_identity(platform, status)):
            raise refusal(platform, rc, "junos_non_els_identity_unqualified")
    if holder.get("junos_firmware"):
        holder["junos_identity"] = parse_identity(platform, status)
        from .query_catalog.junos import LOG_HISTORY_COMMAND
        if command == LOG_HISTORY_COMMAND:
            holder["junos_log_clock"] = clock()
    if holder.get("junos_redundancy"):
        from . import junos_redundancy
        holder["junos_simulated"] = junos_redundancy.is_simulated(status)


def require_read_access(platform: str, query: str, auth, *, refusal) -> None:
    if platform not in PROFILES:
        return
    from .query_catalog.junos import CONFIG_READ_QUERIES, LOG_HISTORY_QUERY
    if query in CONFIG_READ_QUERIES:
        if "read" not in auth.read_inventory.get("config_access", ()):
            raise refusal("Junos configuration reads require config_access read")
    if query == LOG_HISTORY_QUERY:
        auth.require_ssh_query(platform, "uptime")
