"""Classify Fabric Engine captures and mask the secret-class values of ACLI output."""

from __future__ import annotations

import re

from ..disclosure import config_fabric_engine_adapter, voss
from . import fabric_engine_tables
from .query_catalog.catalog_fabric_engine import QUERIES, SNAPSHOT_QUERIES

REDACTION_VERSION = config_fabric_engine_adapter.REDACTION_VERSION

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
_POE_QUERIES = frozenset({"poe_port", "poe_main", "poe_power_measurement"})
# Reads whose text passes through the VOSS secret-class rules (redaction version 2): the whole reply is returned and
# only secret values are masked. They replace the closed projections of redaction version 1 (field allowlists,
# account name and role only, SNMP and SSH headings only, log time stamps only, withheld NTP and syslog lines).
_MASKED_READS = frozenset({
    "version", "cli_info", "snmp", "ssh_global", "boot_flags", "account", "accounts", "ssh_sessions", "log_messages",
    "syslog", "syslog_host", "ntp", "ntp_servers", "ntp_statistics", "boot_choice",
})
_RULE = re.compile(r"[ \t]*[=\-*_]{3,}[ \t]*")
# Column titles of the SNMP community value: the community table and the v1/v2c security name of a target.
_COMMUNITY_TITLE = re.compile(r"(?i)^(?:community(?:[ _-]?(?:name|string))?|name)$")
_SECURITY_NAME_TITLE = re.compile(r"(?i)^(?:sec(?:urity)?[ _-]?name|community(?:[ _-]?(?:name|string))?)$")
_V1V2C = re.compile(r"(?i)^(?:snmp)?v(?:1|2c?)$")
_TITLE_SPLIT = re.compile(r"\S+(?: \S+)*")
_TOTAL = re.compile(r"(?i)[ \t]*total\b")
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
    # The compound Ethernet inventory contains a port-scoped FDB selection.
    # Its parser reconciles the displayed count with the rows in that section.
    selected_fdb = vlan_fdb or query == "ports"
    # The same holds for the ARP table of one router beside the total of all routers.
    part_of_total = (fabric_engine_tables.MAC_DISPLAY_COUNT if selected_fdb else
                     fabric_engine_tables.ARP_DISPLAY_COUNT if query in {"arp", "arp_vrf"} else None)
    if answer.rc == 2 or _PAGER.search(output) or any(
        int(count[1]) != int(count[2])
        and not (part_of_total and int(count[1]) < int(count[2]) and part_of_total.fullmatch(count[0].strip()))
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
        content = [line.casefold() for line in lines if line and not _RULE.fullmatch(line)
                   and not fabric_engine_tables.EXECUTION_TIMESTAMP.fullmatch(line)]
        if query in _POE_QUERIES and answer.rc == 0 and content == ["info: device is not a poe device"]:
            return "not_applicable"
        if (instance := _VRF_INSTANCE_QUERIES.get(query)) and (vrf := parameters.get("vrf")):
            for line in lines:
                if match := _ABSENT_INSTANCE.fullmatch(line):
                    if (match[1].casefold(), match[2].casefold()) == (instance, vrf.casefold()):
                        return "not_applicable"
        # Measured on 9.3.3.0 for a VRF name that the switch does not have.
        if parameters.get("vrf") and "error: the vrf name entered does not correspond to any vrf" in {
            line.casefold() for line in lines
        }:
            return "not_applicable"
    # Any other finished "Error:" reply is the switch refusing the command, as on the other CLIs
    # (for example "Error: The GlobalRouter cannot be accessed by name."), not a transport failure.
    if finished_reply and answer.rc == 1:
        return "unsupported"
    if answer.refusal or answer.rc == 1:
        return "transport_error"
    if not answer.complete or answer.rc != 0:
        return "incomplete"
    if _MALFORMED.search(output):
        return "unparsed"
    # Without a module the detail reply has only the execution timestamp, on 9.3.3.0 framed by rulers.
    if query == "optics_detail" and all(
        not line.strip() or _RULE.fullmatch(line) or fabric_engine_tables.EXECUTION_TIMESTAMP.fullmatch(line.strip())
        for line in output.splitlines()
    ):
        return "empty"
    return "ok" if output.strip() else "incomplete"


def _title_rows(lines):
    """Indexes of the title rows of the ACLI tables.

    A title is a row directly above a ruler. Inside the body of a table (after a title of two or more columns and
    its ruler) a row above a ruler is the last data row and the ruler is the footer before ``Total …``: it closes
    the body and is not a title. A banner (``Community Table`` between two rulers) has one column, so the column
    titles under it are still titles.
    """
    found, columns, body = set(), 0, False
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        if _RULE.fullmatch(line):
            if columns:
                body, columns = columns > 1, 0  # the ruler under a title opens its body
            continue
        following = next((other for other in lines[index + 1:] if other.strip()), "")
        if not _RULE.fullmatch(following):
            continue
        if body:
            body = False  # a data row above the footer ruler
            continue
        found.add(index)
        columns = len(_TITLE_SPLIT.findall(line))
    return found


def _mask_cells(line, starts, selected):
    """Mask the cells of ``line`` that start in a selected column (columns begin at ``starts``)."""
    for match in reversed(list(re.finditer(r"\S+", line))):
        column = max((index for index, start in enumerate(starts) if start <= match.start()), default=0)
        if column in selected:
            line = line[:match.start()] + voss.MASK + line[match.end():]
    return line


def _snmp_table(query, text):
    """Mask the community column of the community table and the v1/v2c security name of a notification target.

    Every row stays. A community table without a recognized title row has every data cell masked, because any of
    them may be the community; the coverage then says so.
    """
    if query not in {"snmp_communities", "snmp_hosts"}:
        return text, True
    title = _COMMUNITY_TITLE if query == "snmp_communities" else _SECURITY_NAME_TITLE
    lines = text.split("\n")
    titles = _title_rows(lines)
    starts, selected, community, recognized = (), set(), False, False
    for number, line in enumerate(lines):
        if number in titles:
            columns = [(match.start(), match.group()) for match in _TITLE_SPLIT.finditer(line)]
            starts = tuple(start for start, _ in columns)
            selected = {index for index, (_, name) in enumerate(columns) if title.fullmatch(name)}
            community = any(columns[index][1].casefold().startswith("community") for index in selected)
            recognized = recognized or bool(selected)
            continue
        if not selected or not line.strip() or _RULE.fullmatch(line) or _TOTAL.match(line):
            continue
        if query == "snmp_hosts" and not community and not any(_V1V2C.fullmatch(cell) for cell in line.split()):
            continue  # the security name of an SNMPv3 target is a user name
        lines[number] = _mask_cells(line, starts, selected)
    rows = [number for number, line in enumerate(lines)
            if number not in titles and line.strip() and not _RULE.fullmatch(line) and not _TOTAL.match(line)]
    if query == "snmp_communities" and not recognized and rows:
        for number in rows:
            lines[number] = re.sub(r"\S+", voss.MASK, lines[number])
        return "\n".join(lines), False
    return "\n".join(lines), True


def project(query, output, state):
    """Return displayable ACLI text before hashing or paging; only secret-class values are masked."""
    if state in {"permission_denied", "unsupported", "transport_error", "not_applicable"}:
        return "", {}
    if query in SNAPSHOT_QUERIES:
        text, coverage = config_fabric_engine_adapter.project(output, query, transport_complete=state == "ok")
        return text, coverage
    if query.startswith("snmp_") or query in _MASKED_READS:
        text, recognized = _snmp_table(query, voss.mask_text(output))
        coverage = {"redaction_version": REDACTION_VERSION}
        if not recognized:
            coverage.update(community_column_unverified=True, details_withheld=True)
        return text, coverage
    return output, {}


def analyze(query, output, state, parameters, projected, *, normalize_mac):
    """Verify displayed coverage and retain useful rows in partial captures."""
    if state not in {"ok", "incomplete"}:
        return [], [], {"complete": state == "empty", "parsed_records": 0, "unparsed_lines": 0}, state
    projection_complete = projected.get("complete", not projected.get("details_withheld"))
    parsed = (fabric_engine_tables.parse(query, output, parameters, normalize_mac=normalize_mac)
              if not projected else None)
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
