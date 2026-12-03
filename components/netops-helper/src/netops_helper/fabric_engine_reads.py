"""Classify Fabric Engine captures and project sensitive ACLI output."""

from __future__ import annotations

import re

from . import config_fabric_engine_adapter, fabric_engine_tables
from .query_catalog.fabric_engine import QUERIES, SNAPSHOT_QUERIES

_ROLE = r"(?:ro|rw|rwa|l1|l2|l3|admin|priv|operator|security|auditor)"
_ACCOUNT = re.compile(
    r"(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]{0,19})\s+(?P<role>" + _ROLE + r")(?=\s|$)", re.I)
_REFUSAL = re.compile(r"(?im)^\s*(?:%\s*)?(?:access denied|permission denied|not authorized|"
                      r"command authorization failed|authorization denied)\b")
_SYNTAX = re.compile(r"(?im)^\s*%\s*(?:invalid|ambiguous|incomplete|unknown|unrecognized)\b")
_ABSENT = {
    "vlan_summary": ("vlan_id", r"Error: invalid vlan id %s"),
    "lag": ("mlt_id", r"Error: invalid mlt id %s"),
    "syslog_host": ("host_id", r"Host %s has not been created yet! Create it first!"),
}
_ABSENT_INSTANCE = re.compile(
    r'(?:Error|Info): (IPV6|BGP|OSPF|OSPFv3) instance does not exist for VRF: "([A-Za-z0-9_.-]{1,16})"',
    re.I,
)
_VRF_INSTANCE_QUERIES = {
    "ipv6_routes_vrf": "ipv6",
    "bgp_summary_vrf": "bgp",
    "bgp_networks_vrf": "bgp",
    "ospf_neighbors_vrf": "ospf",
    "ospf_interfaces_vrf": "ospf",
    "ospfv3_neighbors_vrf": "ospfv3",
}
_CLI_METADATA = re.compile(r"(?:more|screen-lines|telnet-sessions|timeout|monitor duration|monitor interval)"
                           r"\s*:\s*(?:true|false|[0-9]+(?: seconds)?)", re.I)
_SNMP_FLAGS = re.compile(r"(?:AuthenticationTrap|LoginSuccessTrap|ColdStartTrap|WarmStartTrap)"
                         r"\s*:\s*(?:true|false)", re.I)
_SSH_GLOBAL = re.compile(r"(?:Total Active Sessions|version|port|max-sessions|timeout)\s*:\s*(?:v[12]only|[0-9]+)", re.I)
_BOOT_FLAG = re.compile(r"flags enhancedsecure-mode (?:false|true|jitc|non-jitc)", re.I)
_FIELD_PROJECTIONS = {
    "version": re.compile(r"SysDescr\s*:\s*[A-Za-z0-9][-A-Za-z0-9 ._]{0,100} \(v?[0-9]+(?:\.[0-9]+){3}\)", re.I),
    "cli_info": _CLI_METADATA,
    "snmp": _SNMP_FLAGS,
    "ssh_global": _SSH_GLOBAL,
    "boot_flags": _BOOT_FLAG,
}
_LOG_TIME = re.compile(
    r"^\s*(?:(?:\d+ +)?(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d{1,9})?(?:Z| UTC|[+-]\d{2}:\d{2})?)\b|"
    r"CP[0-9]+ +\[(?P<legacy>\d{2}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,9})?)\])"
)
_MALFORMED = re.compile(r"(?im)^\s*(?:error:|--More--|\^)\s*")
_PAGER_COUNT = re.compile(r"(?im)^[ \t]*(\d{1,12}) out of (\d{1,12})\b[^\r\n]*")
_PAGER = re.compile(r"(?im)^\s*--More--")


def read_state(answer, query, output, parameters):
    """Distinguish a missing object or absent hardware from an ACLI/transport failure."""
    if _REFUSAL.search(output):
        return "permission_denied"
    if _SYNTAX.search(output):
        return "unsupported"
    vlan_fdb = query in {"mac_table", "mac_table_backbone_vlan"} and parameters.get("vlan_id") is not None
    if answer.rc == 2 or _PAGER.search(output) or any(
        int(count[1]) != int(count[2])
        and not (vlan_fdb and int(count[1]) < int(count[2])
                 and fabric_engine_tables.MAC_DISPLAY_COUNT.fullmatch(count[0].strip()))
        for count in _PAGER_COUNT.finditer(output)
    ):
        return "incomplete"
    # Core also uses rc 1 and complete=False for finished ACLI replies beginning with Error:.
    # Only the query-specific replies below can establish absence with that status.
    finished_reply = ((answer.rc == 0 and answer.complete and not answer.refusal)
                      or (answer.rc == 1 and answer.refusal == "device_cli_error"))
    if finished_reply:
        lines = [line.strip() for line in output.splitlines()]
        if (missing := _ABSENT.get(query)) is not None and (selected := parameters.get(missing[0])) is not None:
            if any(re.fullmatch(missing[1] % re.escape(selected), line, re.I) for line in lines):
                return "empty"
        if query == "poe_port" and answer.rc == 0 and "info: device is not a poe device" in {
            line.casefold() for line in lines
        }:
            return "not_applicable"
        if (instance := _VRF_INSTANCE_QUERIES.get(query)) and (vrf := parameters.get("vrf")):
            for line in lines:
                if match := _ABSENT_INSTANCE.fullmatch(line):
                    if (match[1].casefold(), match[2].casefold()) == (instance, vrf.casefold()):
                        return "not_applicable"
    if answer.refusal or answer.rc == 1:
        return "transport_error"
    if not answer.complete or answer.rc != 0:
        return "incomplete"
    if _MALFORMED.search(output):
        return "unparsed"
    # The measured detail reply contained only the command execution timestamp.
    if query == "optics_detail" and all(
        not line.strip() or fabric_engine_tables.EXECUTION_TIMESTAMP.fullmatch(line.strip())
        for line in output.splitlines()
    ):
        return "empty"
    return "ok" if output.strip() else "incomplete"


def _safe_fields(output, pattern):
    return [line.strip() for line in output.splitlines() if pattern.fullmatch(line.strip())]


def _projected_rows(rows, details_withheld):
    return "".join(row + "\n" for row in rows), {
        "parsed_records": len(rows), "projected": True, "details_withheld": details_withheld,
    }


def project(query, output, state):
    """Return displayable ACLI text or a closed projection before hashing or paging."""
    if state in {"permission_denied", "unsupported", "transport_error", "not_applicable"}:
        return "", {}
    if pattern := _FIELD_PROJECTIONS.get(query):
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        rows = [line for line in lines if pattern.fullmatch(line)]
        return _projected_rows(rows, len(rows) != len(lines))
    if query in SNAPSHOT_QUERIES:
        text, coverage = config_fabric_engine_adapter.project(output, query, transport_complete=state == "ok")
        return text, coverage
    if query in {"account", "accounts"}:
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        matches = [match for line in lines if (match := _ACCOUNT.match(line))]
        withheld = len(matches) != len(lines) or any(match.end() != len(match.string) for match in matches)
        return _projected_rows([" ".join(match.group("name", "role")) for match in matches], withheld)
    if query.startswith("snmp_") or query == "ssh_sessions":
        # These views have arbitrary string columns (including communities and auth keys).
        # Only known report headings and explicit numeric totals may cross the boundary.
        metadata = _safe_fields(output, re.compile(
            r"(?:SNMP(?:v3)? (?:Host|User|Group|Community|Context|Notify Filter|View)(?: Table| Information)?"
            r"|SSH Session(?:s| Table)?|Total (?:number of )?(?:hosts|users|groups|communities|contexts|views|sessions)"
            r"\s*:\s*[0-9]+)", re.I))
        return "".join(row + "\n" for row in metadata), {"projected": True, "details_withheld": True}
    if query == "log_messages":
        lines = [line for line in output.splitlines() if line.strip()]
        snapshots = lines[-200:]
        timestamps = [match["iso"] or match["legacy"] for line in snapshots if (match := _LOG_TIME.match(line))]
        return "".join(timestamp + " [message redacted]\n" for timestamp in timestamps), {
            "parsed_records": len(timestamps), "details_withheld": True, "bounded": len(lines) > len(snapshots),
        }
    if query in {"syslog", "syslog_host", "ntp", "ntp_servers", "ntp_statistics", "boot_choice"}:
        # Keep standard fields, never opaque key/credential material or custom payloads.
        sensitive = re.compile(r"(?i)\b(?:key(?:id|s|string)?|password\w*|community|passphrase|"
                               r"auth(?:entication)?(?:-key)?|secret|token|enc|certificate)\b")
        return "".join(("[redacted]" if sensitive.search(line) else line) + "\n"
                       for line in output.splitlines()), {}
    return output, {}


def analyze(query, output, state, parameters, projected):
    """Verify displayed coverage and retain useful rows in partial captures."""
    if state not in {"ok", "incomplete"}:
        return [], [], {"complete": state == "empty", "parsed_records": 0, "unparsed_lines": 0}, state
    projection_complete = projected.get("complete", not projected.get("details_withheld"))
    parsed = fabric_engine_tables.parse(query, output, parameters) if not projected else None
    if parsed is None:
        coverage = {"complete": state == "ok" and projection_complete, **projected}
        coverage["complete"] = state == "ok" and projection_complete
        if not coverage["complete"]:
            state = "incomplete"
        elif not output.strip():
            state = "empty" if QUERIES[query].empty_allowed else "incomplete"
            coverage["complete"] = state == "empty"
        return [], [], coverage, state
    rows, unknown, coverage = parsed
    if state == "ok" and coverage["complete"]:
        state = "ok" if rows else ("empty" if QUERIES[query].empty_allowed else "unparsed")
    elif state == "ok":
        state = "incomplete" if rows or not coverage["scope_verified"] else "unparsed"
    coverage["complete"] = state in {"ok", "empty"}
    return rows, unknown, coverage, state
