"""Value masking for EXOS operational service output, before paging and cache."""

from __future__ import annotations

import ipaddress
import re

from netops_core.disclosure.sanitize_rules import _LOG_VALUE, _log_value_edit
from netops_core.disclosure.tracked_spans import edits


_SECRET_LINE = re.compile(
    rf"(?i)^[^:\r\n]*\b(?:password|passwd|secret|(?:shared|private|authentication|privacy)[ -]?key)"
    rf"[ \t]*:[ \t]*(?:ENC[ \t]+)?(?P<value>{_LOG_VALUE})"
)
_ENC = re.compile(rf"\bENC[ \t]+(?P<value>{_LOG_VALUE})")
_COMMUNITY_TOTAL = re.compile(r"Total Read (?:Only|Write) Communities[ \t]*:")
_COMMUNITY_FIELD = re.compile(rf"(?i)^[ \t]*(?:Read (?:Only |Write )?)?Community[ \t]*:[ \t]*(?P<value>{_LOG_VALUE})")
_RECEIVER_HEADING = re.compile(r"(?i)^[ \t]*SNMP Notification Receivers[ \t]*:")
_HEADER_FIELDS = re.compile(r"Source IP Address|IP Address|UDP Port|SNMP Version|\S+", re.I)
_COMPACT_COLUMNS = ["destination", "source ip address", "flags"]
_PORT_COLUMNS = ("port", "udp port")
_VERSION_COLUMNS = ("version", "snmp version")
_RECEIVER_ADDRESS = re.compile(r"(?i)(Destination|Source) Address[ \t]*:[ \t]*(.+)")
_RECEIVER_DETAIL = re.compile(
    r"(?i)(?:Virtual Routers[ \t]*:[ \t]*[\w.-]+"
    r"|Version[ \t]*:[ \t]*v?[123]c?[ \t]+Type[ \t]*:[ \t]*(?:Trap|Inform)"
    r"|Timeout[ \t]*:[ \t]*(?:\d+|-)[ \t]+Retries[ \t]*:[ \t]*(?:\d+|-))"
)
_FIELD = re.compile(rf"(?P<value>{_LOG_VALUE})")
_COMMUNITY_ROW = re.compile(rf"^[ \t]*(?P<value>{_LOG_VALUE})")
_TABLE_RULE = re.compile(r"[- \t]+")


def _address(field: str) -> bool:
    try:
        ipaddress.ip_address(field)
    except ValueError:
        return False
    return True


def _port(field: str) -> bool:
    return re.fullmatch(r"[0-9]{1,5}", field) is not None and 0 < int(field) <= 65535


def _labelled_receiver(line: str) -> bool:
    if match := _RECEIVER_ADDRESS.fullmatch(line):
        if match[1].lower() == "source":
            return match[2].lower() == "not configured" or _address(match[2])
        address, _, port = match[2].rpartition(":")
        return _address(address.strip("[]")) and _port(port)
    return _RECEIVER_DETAIL.fullmatch(line) is not None


def _receiver_header(line: str) -> list[str] | None:
    columns = _HEADER_FIELDS.findall(line.lower())
    public = [column for column in columns if column != "community"]
    if columns.count("community") <= 1 and (
        public == _COMPACT_COLUMNS or (
            len(public) == 3 and public[0] == "ip address"
            and public[1] in _PORT_COLUMNS and public[2] in _VERSION_COLUMNS
        )
    ):
        return columns
    return None


def _receiver_row(line: str, columns: list[str]) -> str | None:
    fields = list(_FIELD.finditer(line))
    if "destination" in columns:
        # The compact table can have a separate /port token and an empty source column.
        destination = columns.index("destination")
        if len(fields) > destination + 1 and fields[destination + 1][0].startswith("/"):
            columns = columns[:destination + 1] + ["port"] + columns[destination + 1:]
        if len(fields) == len(columns) - 1:
            columns = [column for column in columns if column != "source ip address"]
    if len(fields) != len(columns) or line[:fields[0].start()].strip() or line[fields[-1].end():].strip():
        return None
    if any(not line[left.end():right.start()].isspace() for left, right in zip(fields, fields[1:])):
        return None
    community = None
    for column, field in zip(columns, fields):
        value = field[0]
        if column == "community":
            community = field
        elif column == "destination":
            address, separator, port = value.partition("/")
            if not _address(address) or (not _port(port) if separator else "port" not in columns):
                return None
        elif column in ("ip address", "source ip address") and not _address(value):
            return None
        elif column in _PORT_COLUMNS and not _port(value.removeprefix("/")):
            return None
        elif column == "flags" and not re.fullmatch(r"[123][A-Z]{0,4}", value):
            return None
        elif column in _VERSION_COLUMNS and not re.fullmatch(r"v?[123]c?", value, re.I):
            return None
    return line if community is None else edits(line, [_log_value_edit(community)])


def redact_credentials(text: str, *, mask_log_values) -> str:
    """Mask credentials in EXOS service text."""
    return service_output(text, mask_log_values=mask_log_values)[0]


def service_output(text: str, *, mask_log_values) -> tuple[str, bool]:
    """Mask service credentials and report whether all SNMP receiver rows were understood."""
    output = []
    section = None
    columns = None
    complete = True
    for line in text.split("\n"):
        stripped = line.strip()
        if _COMMUNITY_TOTAL.match(stripped):
            section = "communities"
        elif stripped.startswith(("RMON ", "SNMP stats:", "SNMP traps:", "SNMP inform:")):
            section = None
        elif heading := _RECEIVER_HEADING.match(line):
            section = "receivers"
            columns = None
            if line[heading.end():].strip().lower() not in ("", "none"):
                complete = False
                line = line[:heading.end()]
        elif stripped and not _TABLE_RULE.fullmatch(stripped):
            if section == "receivers":
                if header := _receiver_header(line):
                    columns = header
                elif stripped.startswith(("--More--", "Press <SPACE> to continue")):
                    pass
                elif columns is not None:
                    line = _receiver_row(line, columns)
                elif not (_labelled_receiver(stripped) or _COMMUNITY_FIELD.match(line)):
                    line = None
                if line is None:
                    complete = False
                    continue
            elif section == "communities" and stripped.lower() != "none":
                line = mask_log_values(line, _COMMUNITY_ROW)
        output.append(mask_log_values(line, _SECRET_LINE, _COMMUNITY_FIELD, _ENC))
    return "\n".join(output), complete
