"""Cisco IOS/IOS XE and NX-OS management reads: SNMP community block and projections (moved from sanitize)."""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable

from netops_core.disclosure.sanitize_rules import _LOG_QUOTED, _LOG_VALUE, strip_terminal_controls
from netops_core.host import HostUnavailable

_mask_values = None


def bind(*, _mask_log_values):
    """Use the role's span-preserving log masking function."""
    global _mask_values
    _mask_values = _mask_log_values


def _mask_log_values(text, *patterns):
    if _mask_values is None:
        raise HostUnavailable("Helper _mask_log_values is not bound")
    return _mask_values(text, *patterns)


NXOS_SNMP_COMMUNITY_NOTE = "[netops-helper: unrecognized SNMP community-table format; community values masked]"
_NXOS_SNMP_KNOWN_HEADER = re.compile(
    r"[ \t]*Community[ \t]+(?:Group|<REDACTED>)[ \t]*/[ \t]*Access[ \t]+context[ \t]+acl_filter[ \t]*\r?")
_NXOS_SNMP_ROLE_NOTICE = re.compile(
    r"[ \t]*User does not have permission to view community (?:strings\.|<REDACTED>)[ \t]*\r?")
_NXOS_SNMP_BLOCK_START = re.compile(r"[ \t]*Max packetsize:[ \t]*\d+[ \t]*\r?")
_NXOS_SNMP_SECTION_RULE = re.compile(r"_{20,}[ \t]*\r?")
_NXOS_SNMP_SECTION_HEADING = re.compile(
    r"[ \t]*(?:SNMP USERS|NOTIFICATION TARGET USERS \(configured +for sending V3 Inform\))[ \t]*\r?")
_NXOS_SNMP_TABLE_HEADER = re.compile(
    r"(?i)[ \t]*Community(?:[ \t]+Name)?[ \t]+(?:Group|Access|<REDACTED>)(?:[ \t/].*)?\r?"
)
_NXOS_SNMP_TABLE_RULE = re.compile(r"[ \t_-]+\r?")
_NXOS_SNMP_FIRST_CELL = re.compile(rf"^[ \t]*(?P<value>{_LOG_VALUE})")
_NXOS_SNMP_PAGER_SUFFIX = re.compile(r"(?i)(?:--More--|---\(more(?: [0-9]+%)?\)---)[ \t]*\r?$")
# Device status lines stay readable in a masked block, so a refusal or a pager stop is still recognized.
_NXOS_SNMP_STATUS_LINE = re.compile(
    r"(?i)[ \t]*(?:%[ \t]*(?:Authorization failed|Authorization denied|Permission denied|Access denied)\b[^\r\n]*"
    r"|%{1,2}[ \t]*(?:Unrecognized command|Incomplete command|Ambiguous command|Invalid command|Invalid input)\b[^\r\n]*"
    r"|Syntax error while parsing\b[^\r\n]*|Cmd exec error\.|\^|--More--|---\(more(?: [0-9]+%)?\)---"
    r"|Press <SPACE> to continue[^\r\n]*)[ \t]*\r?")


def _nxos_community_block_known(lines: list[str]) -> bool:
    body = [i for i, line in enumerate(lines) if line.strip()]
    if not body:
        return True
    first = lines[body[0]]
    if len(body) == 1 and _NXOS_SNMP_ROLE_NOTICE.fullmatch(first):
        return True
    if not _NXOS_SNMP_KNOWN_HEADER.fullmatch(first):
        return False
    rows_end = next((i for i in range(body[0] + 1, len(lines)) if not lines[i].strip()), len(lines))
    return all(i < rows_end for i in body)


# NX-OS 9.3(12) with a configured community prints no table but one labelled triple per community (verification,
# live Nexus 9300v, NX-OS 9.3(12) capture): `Community name:`, `Community groupname:`, `Context mapped:`. Only the name value is masked
# here; the group and the context stay. A missing, extra, reordered or split line is not this shape.
_NXOS_SNMP_NAME = re.compile(
    r"(?i)(?P<label>[ \t]*Community name:[ \t]*)(?P<value>\S(?:[^\r\n]*?\S)?)(?P<cr>[ \t]*\r?)"
)
_NXOS_SNMP_LABELLED = (
    _NXOS_SNMP_NAME,
    re.compile(r"[ \t]*Community groupname:[ \t]*\S*[ \t]*\r?"),
    re.compile(r"[ \t]*Context mapped:[ \t]*\S*[ \t]*\r?"),
)


def _nxos_community_block_labelled(lines: list[str]) -> list[str] | None:
    """The block with every community name value masked when it holds only blank lines and complete labelled
    triples (at least one); None for any other shape."""
    masked, expected = [], 0
    for line in lines:
        if not line.strip():
            if expected:
                return None
            masked.append(line)
            continue
        match = _NXOS_SNMP_LABELLED[expected].fullmatch(line)
        if not match:
            return None
        masked.append(match["label"] + "<REDACTED>" + match["cr"] if expected == 0 else line)
        expected = (expected + 1) % len(_NXOS_SNMP_LABELLED)
    return masked if not expected and any(line.strip() for line in lines) else None


_NXOS_SNMP_VALUE_LINE = re.compile(r"(?P<label>[ \t]*(?:Community groupname|Context mapped):[ \t]*)(?P<value>[^\r\n]*)")


def redact_short_nxos_community_values(text: str, secrets: Iterable[str]) -> str:
    """Mask community names below the general redaction floor (1-2 bytes, e.g. `ro`) without touching other text.

    The value of every `Community name:` line is masked; on the `Community groupname:` and `Context mapped:` lines
    only a whole whitespace-delimited token equal to the community is replaced, never part of another word."""
    short = {value for value in secrets if value}
    if not short:
        return text
    out = []
    for line in text.split("\n"):
        name = _NXOS_SNMP_NAME.fullmatch(line)
        if name and name["value"].rstrip(" \t") in short:
            line = name["label"] + "<REDACTED>" + name["cr"]
        else:
            other = _NXOS_SNMP_VALUE_LINE.fullmatch(line.rstrip("\r"))
            if other and short.intersection(other["value"].split()):
                value = re.sub(r"[^ \t]+", lambda token: "<REDACTED>" if token[0] in short else token[0], other["value"])
                line = other["label"] + value + line[len(line.rstrip("\r")):]
        out.append(line)
    return "\n".join(out)


def _mask_nxos_snmp_cell(line: str) -> str:
    """Mask a community name or first data cell, keeping the rest of the line."""
    if (not line.strip() or _NXOS_SNMP_STATUS_LINE.fullmatch(line) or _NXOS_SNMP_ROLE_NOTICE.fullmatch(line)
            or _NXOS_SNMP_TABLE_HEADER.fullmatch(line) or _NXOS_SNMP_TABLE_RULE.fullmatch(line)
            or any(pattern.fullmatch(line) for pattern in _NXOS_SNMP_LABELLED[1:])):
        return line
    pager = _NXOS_SNMP_PAGER_SUFFIX.search(line)
    body = line[:pager.start()] if pager else line
    if name := _NXOS_SNMP_NAME.fullmatch(body):
        body = name["label"] + "<REDACTED>" + name["cr"]
    elif re.match(r"(?i)[ \t]*snmp-server[ \t]+(?:community|host|user)\b", body):
        from .hcfg import sanitize___mask_logged_command as _mask_logged_command

        body = _mask_logged_command(body, "cisco_nxos")
    else:
        body = _mask_log_values(body, _NXOS_SNMP_FIRST_CELL)
    return body + (pager[0] if pager else "")


def redact_nxos_snmp_communities(text: str, *, community_secrets: set[str] | None = None) -> tuple[str, bool]:
    """Mask NX-OS community names, returning whether the table format was unrecognized."""
    lines = text.split("\n")
    if community_secrets is not None:
        for line in lines:
            pager = _NXOS_SNMP_PAGER_SUFFIX.search(line)
            if name := _NXOS_SNMP_NAME.fullmatch(line[:pager.start()] if pager else line):
                community_secrets.add(name["value"])
    start = next((i + 1 for i, line in enumerate(lines) if _NXOS_SNMP_BLOCK_START.fullmatch(line)), None)
    if start is None:
        begin, end = 0, len(lines)
    else:
        begin = start
        # The same rule can frame a section heading or underline a table header.
        end = next((i - 1 for i in range(start + 1, len(lines) - 1)
                    if _NXOS_SNMP_SECTION_HEADING.fullmatch(lines[i])
                    and _NXOS_SNMP_SECTION_RULE.fullmatch(lines[i - 1])
                    and _NXOS_SNMP_SECTION_RULE.fullmatch(lines[i + 1])), len(lines))
    block = lines[begin:end]
    labelled = _nxos_community_block_labelled(block)
    if labelled is not None:
        return "\n".join(lines[:begin] + labelled + lines[end:]), False
    masked = [_mask_nxos_snmp_cell(line) for line in block]
    if masked == block:
        return text, False
    unrecognized = not _nxos_community_block_known(block)
    note = [NXOS_SNMP_COMMUNITY_NOTE] if unrecognized else []
    return "\n".join(lines[:begin] + note + masked + lines[end:]), unrecognized


# NX-OS management patterns determine capture completeness.
_NX_G95_NAME = r"[A-Za-z0-9_.@+-]+"
_NX_G95_IPS = r"[0-9A-Fa-f:.]+(?:[ ,]+[0-9A-Fa-f:.]+)*"
_NX_G95_DATE = r"[0-9]{2}:[0-9]{2}:[0-9]{2} [A-Za-z]{1,6} [A-Z][a-z]{2} +[0-9]{1,2} [0-9]{4}"
_NX_G95_AAA_GROUP = rf"(?:local|none|group {_NX_G95_NAME})"
_NX_G95_AAA_COUNTER = (
    r"(?:failed transactions|sucessfull transactions|successful transactions|requests sent|"
    r"requests timed out|responses with no matching requests|responses not processed|"
    r"responses containing errors)"
)
_NX_G95_USERS_HEADER = r"NAME +LINE +TIME +IDLE +PID +COMMENT"
_NX_G95_USER_DATE = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +[0-9]{1,2}"
_NX_G95_SESSION_HEADER = r"Name +Session Owner +Creation Time"
_NX_G95_SESSION_ROW = rf"{_NX_G95_NAME} +{_NX_G95_NAME} +{_NX_G95_DATE}"
_NX_G95_SESSION_COUNT = re.compile(r"Number of active configuration sessions = ([0-9]{1,10})")
_NX_G95_HOST_ROW = re.compile(rf"{_NX_G95_NAME}[ \t]+({_NX_G95_IPS})")
_NX_G95_DNS_HEADER = r"Host[ \t]+Address"
_NX_G95_DNS_VRF_HEADER = r"Vrf +Use-vrf +Token +Config"
_NX_G95_DNS_VRF_SERVER = re.compile(rf"{_NX_G95_NAME} +{_NX_G95_NAME} +name-server\(s\) +({_NX_G95_IPS})")
_NX_G95_SNMP_COUNTER = (
    r"[0-9]+ (?:SNMP packets (?:input|output)|Bad SNMP versions|"
    r"Unknown community (?:name|<REDACTED>)|Illegal operation for community (?:name|<REDACTED>) supplied|"
    r"Encoding errors|Number of (?:requested|altered) variables|"
    r"(?:Get-request|Get-next|Set-request) PDUs|No such name PDU|Bad value PDU|Read Only PDU|"
    r"General errors|Get Responses|Unknown Context name|Access policy violation|Trap PDU|"
    r"Too big errors \(Maximum packet size [0-9]+\)|No such name errors|Bad values errors|"
    r"Get Requests|Get Next Requests|Set Requests|Silent drops)"
)
_NX_G95_AAA_STATS = (
    r"Server is not monitored",
    r"(?:Authentication|Accounting|Authorization) Statistics",
    rf"{_NX_G95_AAA_COUNTER}: [0-9]+",
)
_NX_G95_LINES = {
    "dns_hosts": (
        r"DNS lookup (?:enabled|disabled)",
        r"Name/address lookup (?:uses|does not use) domain service",
        rf"Name servers are +{_NX_G95_IPS}",
        rf"Vrf Name: {_NX_G95_NAME} +Default domain is {_NX_G95_NAME}",
        rf"(?:Default domain name|Domain names|Domain name servers) (?:is|are) {_NX_G95_NAME}",
        _NX_G95_DNS_HEADER,
    ),
    "snmp_statistics": (
        _NX_G95_SNMP_COUNTER,
        r"Max packetsize: [0-9]+",
        r"SNMP Tcp Authentication Flag *: (?:Enabled|Disabled)\.",
        r"SNMP protocol *: (?:Enabled|Disabled)",
    ),
    "snmp_engine_id": (
        r"Local SNMP engineID: \[Hex\] [0-9A-Fa-f]{10,64}",
        r"\[Dec\] [0-9]{1,3}(?::[0-9]{1,3}){4,31}",
    ),
    "aaa_authentication": (
        rf"(?:default|console|iscsi|dhchap): {_NX_G95_AAA_GROUP}(?: (?:local|none))*",
    ),
    "radius_statistics": _NX_G95_AAA_STATS,
    "tacacs_statistics": _NX_G95_AAA_STATS,
    "users": (
        _NX_G95_USERS_HEADER,
        rf"{_NX_G95_NAME} +(?:pts/[0-9]+|tty[0-9]+) +{_NX_G95_USER_DATE} +[0-9]{{2}}:[0-9]{{2}}"
        r" +(?:\.|old|[0-9:]+) +[0-9]+(?: +\([0-9a-fA-F:.]+\))?",
    ),
    "ssh_server": (r"ssh version [0-9]+ is (?:enabled|disabled)",),
    "configuration_sessions": (
        r"Session Manager Database:", r"-{20,}", _NX_G95_SESSION_HEADER, _NX_G95_SESSION_ROW,
        r"There are no active configuration sessions", _NX_G95_SESSION_COUNT.pattern,
    ),
}
_NX_G95_LINE = {query: re.compile("|".join(patterns)) for query, patterns in _NX_G95_LINES.items()}
_NX_G95_REQUIRED = {
    "dns_hosts": (r"DNS lookup (?:enabled|disabled)", _NX_G95_DNS_HEADER),
    "snmp_statistics": (r"[0-9]+ SNMP packets input", r"[0-9]+ SNMP packets output",
                        r"Max packetsize: [0-9]+", r"[0-9]+ Trap PDU", r"[0-9]+ Silent drops",
                        r"SNMP protocol *: (?:Enabled|Disabled)"),
    "snmp_engine_id": _NX_G95_LINES["snmp_engine_id"],
    "aaa_authentication": (r"default: .*", r"console: .*"),
    "radius_statistics": (r"Authentication Statistics", r"Accounting Statistics"),
    "tacacs_statistics": (r"Authentication Statistics", r"Authorization Statistics", r"Accounting Statistics"),
    "users": (_NX_G95_USERS_HEADER,),
    "ssh_server": _NX_G95_LINES["ssh_server"],
    "configuration_sessions": (r"Session Manager Database:", _NX_G95_SESSION_HEADER),
}
_NX_G95_PAGER = re.compile(r"(?i)(--More--|---\(more(?: [0-9]+%)?\)---|Press <SPACE> to continue)")
_NX_G95_SYNTAX = re.compile(r"Syntax error while parsing '[^'\n]*'")
_NXOS_SNMP_HOST_PREFIX = r"\S+[ \t]+\d+[ \t]+v(?:1|2c|3)[ \t]+(?:noauth|auth|priv)[ \t]+(?:trap|inform)"
_NXOS_SNMP_HOST = re.compile(
    rf"(?i)^[ \t]*\S+[ \t]+\d+[ \t]+v(?:1|2c)[ \t]+(?:noauth|auth|priv)[ \t]+(?:trap|inform)"
    rf"[ \t]+(?P<value>{_LOG_VALUE})"
)
_NXOS_SNMP_USER_TABLE = re.compile(
    rf"(?i)User +Auth +Priv(?:\(enforce\))?(?: +Groups +acl_filter)?|"
    rf"Host +Port +Version +Level +Type +SecName|{_NXOS_SNMP_HOST_PREFIX}[ \t]+{_LOG_VALUE}|"
    rf"{_NX_G95_NAME}[ \t]+(?:md5|sha[\d-]*|none)[ \t]+(?:3?des|aes[\d-]*|none)"
    rf"(?:\((?:yes|no)\))?(?:[ \t]+{_NX_G95_NAME})*"
)
_NXOS_SNMP_CONTEXT_TABLE = re.compile(
    r"-{20,}|Context +\[Protocol instance, VRF, Topology,\]|\[vlan, MST\]|"
    r"(?:(?:vlan-)?\d+ *)?,"
)


def _nxos_dns_addresses(value: str) -> bool:
    try:
        for address in re.split(r"[ ,]+", value):
            ipaddress.ip_address(address)
    except ValueError:
        return False
    return True


def nxos_management_output(query: str, output: str) -> tuple[str, bool]:
    """Mask management credential values and report whether the capture is complete."""
    accepted = _NX_G95_LINE[query]
    body = strip_terminal_controls(output)
    if query == "snmp_statistics":
        body, table_unrecognized = redact_nxos_snmp_communities(body)
    else:
        table_unrecognized = False
    fields = []
    safe = []
    complete = not table_unrecognized
    in_snmp_details = False
    in_snmp_user_tables = False
    past_snmp_protocol = False
    in_dns_cache = False
    in_dns_vrf_table = False
    has_dns_vrf_server = False
    for line in body.split("\n"):
        value = line.strip()
        fields.append(value)
        if query == "snmp_statistics":
            line = _mask_log_values(line, _NXOS_SNMP_HOST, _CISCO_MGMT_CREDENTIAL)
        else:
            line = _mask_log_values(line, _CISCO_MGMT_CREDENTIAL)
        safe.append(line)
        if not value:
            continue
        if _NX_G95_PAGER.search(value):
            complete = False
        elif _NX_G95_SYNTAX.fullmatch(value) or value in {
            "% Permission denied for the role", "Cmd exec error.", "RADIUS server not found"
        }:
            complete = False
        elif query == "snmp_statistics" and value.startswith("SNMP Tcp Authentication Flag"):
            in_snmp_details = False
            complete = complete and bool(accepted.fullmatch(value))
        elif in_snmp_details:
            if _NXOS_SNMP_SECTION_HEADING.fullmatch(value):
                in_snmp_user_tables = True
            elif in_snmp_user_tables and not _NXOS_SNMP_TABLE_RULE.fullmatch(value):
                complete = complete and bool(_NXOS_SNMP_USER_TABLE.fullmatch(value))
        elif past_snmp_protocol and _NXOS_SNMP_CONTEXT_TABLE.fullmatch(value):
            continue
        elif query == "snmp_statistics" and value.startswith(("sys contact:", "sys location:")):
            continue
        elif query == "dns_hosts" and value.startswith("Name servers are "):
            complete = complete and _nxos_dns_addresses(value.removeprefix("Name servers are ").strip())
        elif query == "dns_hosts" and in_dns_cache and (host := _NX_G95_HOST_ROW.fullmatch(value)):
            complete = complete and _nxos_dns_addresses(host[1])
        elif query == "dns_hosts" and re.fullmatch(_NX_G95_DNS_VRF_HEADER, value):
            in_dns_vrf_table = True
        elif in_dns_vrf_table and (server := _NX_G95_DNS_VRF_SERVER.fullmatch(value)):
            has_dns_vrf_server = _nxos_dns_addresses(server[1])
            complete = complete and has_dns_vrf_server
        elif in_dns_vrf_table and has_dns_vrf_server and line.startswith(" ") and _nxos_dns_addresses(value):
            continue
        elif accepted.fullmatch(value):
            if query == "dns_hosts" and re.fullmatch(_NX_G95_DNS_HEADER, value):
                in_dns_cache = True
                in_dns_vrf_table = False
            if query == "snmp_statistics":
                in_snmp_details = value.startswith("Max packetsize:")
                past_snmp_protocol = value.startswith("SNMP protocol")
        else:
            complete = False
    complete = complete and all(any(re.fullmatch(pattern, value) for value in fields)
                                for pattern in _NX_G95_REQUIRED[query])
    if query in ("radius_statistics", "tacacs_statistics") and complete:
        counters = re.split(r"(?:Authentication|Accounting|Authorization) Statistics\n", "\n".join(fields))[1:]
        complete = len(counters) == len(_NX_G95_REQUIRED[query]) and all(
            len(set(re.findall(rf"(?m)^({_NX_G95_AAA_COUNTER}): [0-9]+$", section))) == 7
            for section in counters
        )
    if query == "configuration_sessions":
        rows = sum(bool(re.fullmatch(_NX_G95_SESSION_ROW, field)) for field in fields)
        counts = [int(match[1]) for field in fields if (match := _NX_G95_SESSION_COUNT.fullmatch(field))]
        complete = complete and (counts == [rows] or (
            not rows and not counts and "There are no active configuration sessions" in fields))
    return "\n".join(safe), complete


# IOS / IOS XE management row patterns determine capture completeness.
_IOS_MGMT_ADDR = r"(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[a-f0-9]*:[a-f0-9:.]+)"
_IOS_MGMT_NAME = r"[a-z0-9_][a-z0-9_.@-]*"
_IOS_MGMT_DNS = r"[a-z0-9_][a-z0-9_.-]*"
_IOS_MGMT_HEX_ID = r"[a-f0-9]{10,64}"
_IOS_MGMT_REMOTE_HEADER = r"Remote Engine ID +IP-addr +Port"
_IOS_MGMT_REMOTE_ROW = rf"{_IOS_MGMT_HEX_ID} +(?:remote +)?{_IOS_MGMT_ADDR} +\d+"
_IOS_MGMT_TIME = r"(?:\d+(?:[wdhms]\d*)*|\d+:\d+(?::\d+)?)"
_IOS_RADIUS_COUNTER = (
    r"(?:(?:Maximum|Current) (?:inQ|waitQ|doneQ) length|Total responses seen|Packets (?:with|without) responses|"
    r"Access (?:Rejects|Accepts)|(?:Average|Maximum) response delay\(ms\)|Number of Radius timeouts|"
    r"Radius Timers (?:Started|Created|Create Failed|Stopped|Stop Failed|Outstanding|Added|Add Failed|Jitterred|Jitter Failed)|"
    r"Duplicate ID detects|Buffer Allocation Failures|Maximum Buffer Size \(bytes\)|"
    r"Malformed Responses|Bad Authenticators|Unknown Responses|<= 2ms|\d+-\d+m(?:s)?|>100ms)"
    r" *: +(?:NA|\d+)(?: +(?:NA|\d+)){0,2}"
)
_IOS_MGMT_ROWS = {
    "aaa_servers": (
        rf"(?:RADIUS|TACACS\+?): id \d+, priority \d+, host {_IOS_MGMT_ADDR}"
        rf"(?:, auth-port \d+, acct-port \d+|, port \d+)(?:, hostname {_IOS_MGMT_DNS})?",
        r"(?:State|Platform State from (?:SMD|WNCD \(\d+\)))[ ]*: current (?:UP|DOWN|DEAD|UNKNOWN)"
        r"(?:, duration \d+s, previous duration \d+s)?",
        r"(?:(?:SMD )?Platform )?Dead: total time \d+s, count \d+",
        r"Quarantined: (?:Yes|No)",
        r"(?:Authen|Author|Acct): request \d+, timeouts \d+, failover \d+, retransmission \d+",
    ),
    "radius_statistics": (
        r"Auth\. +Acct\. +Both", _IOS_RADIUS_COUNTER,
        r"Source Port Range: \(\d+ ports? only\)", r"\d+ +- +\d+",
        r"Last used Source Port/Identifier:", r"\d+/\d+",
        rf"Elapsed time since counters last cleared: {_IOS_MGMT_TIME}", r"Radius Latency Distribution:",
    ),
    "tacacs_statistics": (
        rf"Tacacs\+ Server(?: +- +(?:private|public))? *: +{_IOS_MGMT_ADDR}(?:/\d+)?",
        r"(?:Socket (?:opens|closes|aborts|errors|timeouts)|Failed Connect Attempts|"
        r"Total Packets (?:Sent|Recv)|Expected Replies) *: +\d+",
        r"No current connection",
    ),
    "snmp_statistics": (
        r"Chassis: [a-z0-9-]+", r"\d+ SNMP packets (?:input|output)",
        r"\d+ (?:Bad SNMP version errors|Unknown community name|Illegal operation for community name supplied|"
        r"Encoding errors|Number of (?:requested|altered) variables|(?:Get-(?:request|next|bulk)|Set-request|"
        r"Inform-request|Inform response|Response|Trap) PDUs|Timeouts|Drops|Responses with errors|"
        r"Too big errors(?: \(Maximum packet size \d+\))?|No such name errors|Bad values errors|General errors)",
        r"SNMP (?:logging|informs): (?:enabled|disabled)",
        r"SNMP Manager-role (?:input|output) packets",
        r"Informs in flight \d+/\d+ \(current/max\)",
        rf"Logging to {_IOS_MGMT_ADDR}(?:\.\d+)?(?:, \d+/\d+, \d+ sent, \d+ dropped\.)?",
        r"\d+ sent, \d+ in-flight, \d+ retries, \d+ failed, \d+ dropped",
        rf"Destination: {_IOS_MGMT_ADDR}(?:\.\d+)?",
    ),
    "snmp_engine_id": (
        rf"Local SNMP engineID: {_IOS_MGMT_HEX_ID}", _IOS_MGMT_REMOTE_HEADER,
    ),
    "dns_hosts": (
        rf"(?:Name lookup view:|Default domain is) {_IOS_MGMT_DNS}",
        r"(?:Default domain is not set|Name/address lookup uses (?:static mappings|domain service))",
        rf"Name servers are {_IOS_MGMT_ADDR}(?:[, ]+{_IOS_MGMT_ADDR})*",
        r"Codes: UN - unknown, EX - expired, OK - OK, \?\? - revalidate",
        rf"Domain list: {_IOS_MGMT_DNS}(?:, +{_IOS_MGMT_DNS})*",
        r"temp - temporary, perm - permanent", r"NA - Not Applicable None - Not defined",
        r"Host +(?:Port +)?Flags? +Age +Type +Address\(es\)",
        r"NAME +TTL +CLASS +TYPE +DATA/ADDRESS", r"-{5,}",
        rf"{_IOS_MGMT_DNS} +(?:(?:None|NA|\d+) +)?\((?:temp|perm), +(?:OK|EX|\?\?|UN)\)"
        rf" +(?:NA|\d+) +(?:IP|IPv6) +{_IOS_MGMT_ADDR}(?: +{_IOS_MGMT_ADDR})*",
        rf"{_IOS_MGMT_DNS} +\d+ +IN +(?:(?:A|AAAA) +{_IOS_MGMT_ADDR}|(?:CNAME|NS|PTR) +{_IOS_MGMT_DNS})",
        rf"{_IOS_MGMT_ADDR}(?: +{_IOS_MGMT_ADDR})*",
    ),
    "users": (
        r"Line +User +Host\(s\) +Idle +Location", r"Interface +User +Mode +Idle +Peer Address",
        rf"\*? *\d+ +(?:con|aux|vty|tty) +\d+ +(?:{_IOS_MGMT_NAME} +)?"
        rf"(?:idle|Virtual-Access\d+) +{_IOS_MGMT_TIME}(?: +(?:{_IOS_MGMT_ADDR}|{_IOS_MGMT_DNS}))?",
    ),
    "ssh_sessions": (
        r"Connection +Version +(?>Mode +)?Encryption +Hmac\s+State\s+Username",
        r"%?\s*No SSH(?:v[12])? server connections(?: running)?\.?",
        rf"\d+ +[12]\.\d +(?:(?:IN|OUT) +)?"
        r"(?:aes(?:128|192|256)-(?:cbc|ctr|gcm(?:@(?:openssh\.com|o))?)|3des(?:-cbc)?|chacha20-pol(?:y1305@openssh\.com)?|none)"
        r"(?: *(?:hmac-(?:sha1(?:-96)?|sha2-(?:256|512)|md5(?:-96)?)(?:-etm@openssh\.com)?|none))?"
        rf" +Session (?:started|closed)(?: +{_IOS_MGMT_NAME})?",
    ),
    "lines": (
        r"Tty +Typ +Tx/Rx +A +Modem +Roty +AccO +AccI +Uses +Noise +Overruns +Int",
        r"\*? *\d+ +(?:CTY|AUX|VTY|TTY) +(?:\d+/\d+ +)?(?:[-0-9]+ +){5}\d+ +\d+ +\d+/\d+ +[-0-9]+",
        r"Line\(s\) not in async mode -or- with no hardware support:", r"\d+(?:-\d+)?(?: *, *\d+(?:-\d+)?)*",
    ),
}
_IOS_MGMT_PATTERNS = {query: re.compile("|".join(f"(?:{row})" for row in rows), re.I)
                      for query, rows in _IOS_MGMT_ROWS.items()}
_IOS_MGMT_PAGER = re.compile(r"--[ ]*More[ ]*--|\(q(?:uit)?\s+to\s+abort\)", re.I)
_IOS_MGMT_REFUSAL = re.compile(
    r"(?:%\s*(?:Invalid input detected|Incomplete command|Ambiguous command|Invalid command|"
    r"Authorization (?:failed|denied)|Permission denied|Access denied)|"
    r"Command authorization failed|Line has invalid autocommand)\b", re.I
)
_IOS_MGMT_AUTOCOMMAND = re.compile(r'(?i)^(\s*Line has invalid autocommand ")(.*)("\s*)$')
_CISCO_MGMT_CREDENTIAL = re.compile(
    rf"(?i)(?<![\w-])(?:key|(?:auth(?:entication)?|priv(?:acy)?|localized)[ -]+key|"
    rf"(?:shared[ -])?secret|community(?:[ \t]+(?:name|string|index|securityname))?)[ \t]*[:=][ \t]*"
    rf"""(?P<value>{_LOG_QUOTED}|(?:(?!--More--)[^\s,;"'])+)"""
)
_IOS_SNMP_TARGET_USER = re.compile(
    rf"(?i)^[ \t]*user[ \t]*:[ \t]*(?P<value>{_LOG_VALUE})"
    r"(?=[ \t]+security model[ \t]*:[ \t]*v(?:1|2c)\b)"
)
_IOS_MGMT_REQUIRED = {
    "aaa_servers": (r"^(?:RADIUS|TACACS\+?): id", r"^ *State: current"),
    "radius_statistics": (r"^ *Auth\. +Acct\. +Both", r"^ *Total responses seen:", r"^ *Current doneQ length:"),
    "tacacs_statistics": (r"^Tacacs\+ Server", r"^ *Total Packets Recv:"),
    "snmp_statistics": (r"^ *\d+ SNMP packets input", r"^ *\d+ SNMP packets output", r"^ *\d+ Trap PDUs"),
    "snmp_engine_id": (r"^Local SNMP engineID:",),
    "dns_hosts": (r"^(?:Default domain is|Name servers are)", r"^(?:Host +(?:Port +)?Flags?|NAME +TTL)"),
    "users": (r"^ *Line +User +Host", r"^ *\*? *\d+ +(?:con|aux|vty|tty)"),
    "ssh_sessions": (r"^(?:Connection +Version|%? *No SSH)", r"^(?: *\d+ +[12]\.\d|%? *No SSH)"),
    "lines": (r"^ *Tty +Typ", r"^\s*\*? *\d+ +(?:CTY|VTY|TTY)"),
}


def redact_ios_management(query: str, output: str, *, classic_ios=False) -> tuple[str, bool]:
    """Mask credential values and report whether the management capture is complete."""
    from .hcfg import sanitize___mask_logged_command as _mask_logged_command

    rows = _IOS_MGMT_PATTERNS[query]
    safe = []
    incomplete = False
    remote_engines = False
    body = strip_terminal_controls(output.replace("\r\n", "\n"))
    pager = bool(_IOS_MGMT_PAGER.search(body))
    for line in body.split("\n"):
        row = line.strip()
        if query == "snmp_engine_id" and re.fullmatch(_IOS_MGMT_REMOTE_HEADER, row, re.I):
            remote_engines = True
        remote_engine = remote_engines and re.fullmatch(_IOS_MGMT_REMOTE_ROW, row, re.I)
        known = not row or rows.fullmatch(row) or remote_engine or (
            query in {"snmp_statistics", "snmp_engine_id"} and row == "%SNMP agent not enabled")
        if not known or _IOS_MGMT_REFUSAL.match(row):
            remote_engines = False
            incomplete = True
        if autocommand := _IOS_MGMT_AUTOCOMMAND.fullmatch(line):
            line = autocommand[1] + _mask_logged_command(autocommand[2], "cisco_xe") + autocommand[3]
        elif _CISCO_MGMT_CREDENTIAL.search(line):
            line = _mask_log_values(line, _CISCO_MGMT_CREDENTIAL)
        else:
            line = _mask_logged_command(line, "cisco_xe")
        if query == "snmp_statistics":
            line = _mask_log_values(line, _IOS_SNMP_TARGET_USER)
        safe.append(line)
    projected = "\n".join(safe)
    complete = not incomplete and not pager and all(
        re.search(required, projected, re.I | re.M) for required in _IOS_MGMT_REQUIRED[query])
    if complete and classic_ios and query in {"aaa_servers", "tacacs_statistics"}:
        heading, required = _IOS_MGMT_REQUIRED[query]
        blocks = re.split(rf"(?={heading})", projected, flags=re.I | re.M)[1:]
        complete = all(re.search(required, block, re.I | re.M) for block in blocks)
    return projected, complete


_ACCESS_SESSION_REDIRECT = re.compile(
    r"(?im)^[ \t]*URL[ \t]+Redirect[ \t]*:[ \t]*(?:(?!--More--)[^\s#])+"
)
_ACCESS_SESSION_TOKEN = re.compile(
    r"(?i)([?&](?:sessionId|token)=)(?!<REDACTED>)[^&\s<>'\"]+"
)


def redact_access_session_redirect(output: str) -> str:
    """Mask per-session values in an access-session redirect URL."""
    return _ACCESS_SESSION_REDIRECT.sub(
        lambda redirect: _ACCESS_SESSION_TOKEN.sub(r"\1<REDACTED>", redirect[0]),
        strip_terminal_controls(output),
    )
