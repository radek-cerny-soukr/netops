"""EOS interface, identity, counter and DHCP rules."""
from __future__ import annotations

import re
from typing import Any

from netops_core.read.normalization import IdentityError, _one, _optional

QUERIES = {'arista_eos': 'ip_interfaces'}


def ip_interfaces_eos(table, text, *, scan, address, name):
    """EOS `show ip interface brief`: the address carries its prefix length."""

    def handle(raw, value):
        if value == 'Address' or re.fullmatch(r'Interface\s+IP Address\s+Status\s+Protocol\s+MTU(?:\s+Owner)?', value):
            return []
        m = re.fullmatch(r'(\S+)\s+(\S+)\s+(up|down|admin down)\s+(\S+)\s+\d+(?:\s+\S+)?', value)
        if not m:
            return None
        row = {'interface': name(m[1]), 'admin_status': 'down' if m[3] == 'admin down' else 'up',
               'oper_status': 'up' if m[4] == 'up' else 'down'}
        return [] if m[2] == 'unassigned' else address(row, m[2])
    return scan(text, handle)


PARSERS = {'arista_eos': ip_interfaces_eos}


def parse_identity(profile, record, output, warnings):
    if profile == "arista_eos":
        record.update(
            model=_optional(output, r"^Arista[ \t]+(\S+)(?:[ \t].*)?$", "model", warnings),
            os_version=_one(output, r"^Software image version:[ \t]*(\S+)"),
            serial_number=_optional(output, r"^Serial number:[ \t]*(\S+)", "serial_number", warnings),
            uptime=_optional(output, r"^Uptime:[ \t]*(.+)$", "uptime", warnings),
        )
        if not re.search(r"(?m)^Arista[ \t]+\S", output):
            raise IdentityError("identity_os_mismatch")
        return True
    return False


identity_supplements = {
    "arista_eos": ("hostname",),
}
supplement_identity = {
    "hostname": {"hostname": r"^(?:Hostname:[ \t]*|[ \t]*Hostname:[ \t]*)(\S+)"},
}

_EOS_PRIVILEGED = re.compile(r"(?mi)^[ \t]*% Invalid input \(privileged mode required\) at line [0-9]+[ \t]*\r?$")
EOS_UNAVAILABLE_LINE = (r'%[ \t]*Unavailable command(?: \(not supported on this hardware platform\))?'
                        r'(?: at line [0-9]+)?')
_EOS_UNAVAILABLE = re.compile(r'(?mi)^[ \t]*' + EOS_UNAVAILABLE_LINE + r'[ \t]*\r?$')


def eos_bgp_disabled(output: str, vrf: str = 'default') -> bool:
    return output.strip() == f'BGP is disabled for VRF {vrf}'


_BGP_SUMMARY = re.compile(r'show ip bgp summary(?: vrf ([A-Za-z0-9_.:-]+))?')


def confirmed_bgp_disabled(output: str, profile: str | None, command: str | None) -> bool:
    """Match an entire qualified BGP summary reply, including its scope."""
    if profile == 'arista_eos' and command:
        summary = _BGP_SUMMARY.fullmatch(command)
        return bool(summary and eos_bgp_disabled(output, summary[1] or 'default'))
    return False


# The commands that EOS answers with `% BGP inactive` where no BGP process is configured (cEOS 4.36.1F, exit status 1).
_BGP_SUMMARIES = ("show ip bgp summary", "show ipv6 bgp summary")


def states_not_configured(profile: str | None, command: str | None) -> bool:
    """Whether a whole reply to this command can state that its function is not configured."""
    return profile == 'arista_eos' and command is not None and (
        command in _BGP_SUMMARIES or _BGP_SUMMARY.fullmatch(command) is not None)


def confirmed_not_configured(output: str, profile: str | None, command: str | None, rc: int | None) -> bool:
    """Match an entire reply that states that the function of this very command is not configured.

    `! IPv6 routing not enabled` is deliberately not one: the same reply counts routes that it does not list
    (`Displaying 0 of 3 IPv6 routing table entries`)."""
    return (profile == 'arista_eos' and command in _BGP_SUMMARIES and rc in (0, 1, None)
            and output.strip().splitlines() == [f'> {command}', '% BGP inactive at line 1'])


def output_status(profile, output):
    if profile == 'arista_eos' and _EOS_PRIVILEGED.search(output):
        return 'permission_denied'
    if profile == 'arista_eos' and _EOS_UNAVAILABLE.search(output):
        return 'unsupported'
    return None


def permission_refused(profile, output, *, _CISCO_RO_REFUSAL):
    if profile == "arista_eos" and _EOS_PRIVILEGED.search(output):
        return True
    if profile == "arista_eos":
        return _CISCO_RO_REFUSAL.search(output) is not None
    return False


def template_refused(profile, output, *, _TEMPLATE_ERROR):
    return profile == "arista_eos" and _TEMPLATE_ERROR.search(output) is not None


PROFILES = ('arista_eos',)


def request(interface, *, normalize_port):
    filters = {}
    if interface is not None:
        # This is a local filter over whole-port reads, not a CLI slot.
        value = normalize_port(interface)['name']
        filters['port'] = normalize_port(value)['name']
    return 'interfaces_counters_errors', {}, filters


def read_cost(profile, enabled_queries):
    return profile == 'arista_eos' and 'interfaces_counters_discards' in enabled_queries


def port_errors_read(profile, status, enabled_queries):
    if profile == 'arista_eos' and status in ('ok', 'empty', 'unparsed'):
        if read_cost(profile, enabled_queries):
            return 'interfaces_counters_discards', None
        return None, 'discards_query_not_enabled'
    return None, None


CAMPUS = frozenset({'arista_eos'})
port_vlan_read = dict.fromkeys(CAMPUS, ('interfaces', 'port_vlan'))


def port_vlan_parse(query, text, *, campus_interfaces, trunks):
    return campus_interfaces(text) if query == 'interfaces' else trunks(text)


_EOS_RELAY_COUNTS = re.compile(
    r"(All (?:Req|Resp)|[A-Za-z][A-Za-z0-9./-]*)[ \t]+"
    r"([0-9]{1,20})[ \t]+([0-9]{1,20})[ \t]+([0-9]{1,20})(?:[ \t]+(.+))?"
)


def eos_relay_counters(text: str) -> dict[str, Any]:
    """Read complete EOS relay counter rows without treating truncated rows as zeros."""
    rows = []
    globals_seen = set()
    incomplete = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line in {"DHCP Packets", "Dhcp Packets"}:
            continue
        columns = line.replace("|", " ").split()
        if (columns and columns[0] in {"Globals", "Interface"}
                and columns[1:] == ["Rcvd", "Fwdd", "Drop", "Last", "Cleared"]):
            continue
        if set(line) <= {"-", "|", " "} or columns == ["Dhcp", "Packets"]:
            continue
        match = _EOS_RELAY_COUNTS.fullmatch(line.replace("|", " ").strip())
        if match is None:
            incomplete = True
            continue
        interface, received, forwarded, dropped, cleared = match.groups()
        if interface in {"All Req", "All Resp"}:
            globals_seen.add(interface)
        rows.append({"interface": interface, "received": int(received), "forwarded": int(forwarded),
                     "dropped": int(dropped), "last_cleared": cleared})
    return {"complete": not incomplete and globals_seen == {"All Req", "All Resp"}, "rows": rows}
