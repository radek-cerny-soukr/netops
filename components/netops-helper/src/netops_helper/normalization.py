"""Small text adapters above the canonical query catalogue; no transport or CLI list."""
from __future__ import annotations

import re

from netops_core.api import Family
from netops_core.registry import layer
from netops_core.cisco_identity import is_ios_xe
from netops_core.read.normalization import (  # noqa: F401  (the same code of the Core, under the names this module has always had)
    IDENTITY_FIELDS, IdentityError, RESULT_STATES, _one, _optional, counter_delta, source_record,
    response_envelope as _response_envelope,
)


# One profile per OS; the device type (switch/router/firewall) is an inventory
# attribute that only enables template groups, never an identity check.
IDENTITY_PROFILES = frozenset({
    "exos", "cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos",
    "juniper_junos", "juniper_junos_els", "linux", "fabric_engine",
})

# Platforms whose identity is read by a layer of their plugin.
PLUGIN_LAYERS = {"linux": "read.identity_linux", "exos": "read.identity_exos"}


def _family(profile):
    from . import plugin_host
    return plugin_host.family_layer(profile, PLUGIN_LAYERS[profile]) if profile in PLUGIN_LAYERS else None


def _nxos_sku(chassis: str | None) -> str | None:
    """Keep the SKU only: 'Nexus9000 C9336C-FX2' -> 'C9336C-FX2'; 'Nexus5548' stays."""
    match = re.match(r"(?i)nexus[ \t]*[0-9]*[ \t]+(\S+)", chassis or "")
    return match[1] if match else chassis


def parse_identity(profile: str, output: str, warnings: list[str] | None = None) -> dict:
    """Require an OS signature and version; read model, serial and uptime as data only.

    Only the operating system is verified. The hardware model never decides
    whether a device may be read; an unreadable model is reported by the caller.
    """
    record = dict.fromkeys(IDENTITY_FIELDS)
    family = _family(profile)
    if family is not None:
        family.read_identity(record, output, warnings)
    elif profile in {"cisco_ios", "cisco_xe"}:
        xe = is_ios_xe(output)
        ios = re.search(r"(?mi)^Cisco IOS Software,", output)
        if not (xe if profile == "cisco_xe" else ios and not xe):
            raise IdentityError("identity_os_mismatch")
        record.update(
            os_version=_one(output, r"^Cisco IOS XE Software, Version[ \t]+(\S+)" ) if xe else None,
            model=_optional(output, r"^cisco[ \t]+(\S+)[ \t]+\([^)\r\n]*\)[ \t]+(?:processor|with)\b", "model", warnings),
            serial_number=_optional(output, r"^Processor [Bb]oard ID[ \t]+(\S+)", "serial_number", warnings),
            hostname=_optional(output, r"^[ \t]*(\S+)[ \t]+uptime is .+$", "hostname", warnings),
            uptime=_optional(output, r"^[ \t]*\S+[ \t]+uptime is (.+)$", "uptime", warnings),
        )
        if not record["os_version"]:
            record["os_version"] = _one(output, r"^Cisco IOS Software(?:,| \[[^\]\r\n]+\],).*?\bVersion[ \t]+([^, \t\r\n]+)")
    elif profile == "cisco_nxos":
        if not re.search(r"(?mi)^Cisco (?:Nexus Operating System \(NX-OS\) Software|NX-OSv)", output):
            raise IdentityError("identity_os_mismatch")
        record.update(
            os_version=_one(output, r"^[ \t]*(?:NXOS|system):[ \t]+version[ \t]+(\S+)"),
            model=_nxos_sku(_optional(output, r"^[ \t]*cisco[ \t]++(\S(?:.*?\S)?)[ \t]++[Cc]hassis\b", "model", warnings)),
            serial_number=_optional(output, r"^[ \t]*Processor Board ID[ \t]+(\S+)", "serial_number", warnings),
            hostname=_optional(output, r"^[ \t]*Device name:[ \t]*(\S+)", "hostname", warnings),
            uptime=_optional(output, r"^Kernel uptime is (.+)$", "uptime", warnings),
        )
    elif not (layer(Family.ARISTA, "read.hport").parse_identity(profile, record, output, warnings)
              or layer(Family.JUNIPER, "read.hport").parse_identity(profile, record, output, warnings)):
        raise IdentityError("identity_unsupported")
    version_pattern = getattr(family, "VERSION_PATTERN", r"[0-9][A-Za-z0-9_.()+:-]*")
    if not record["os_version"] or not re.fullmatch(version_pattern, record["os_version"]):
        raise IdentityError("identity_unparsed")
    return record


def identity_supplements(profile: str) -> tuple[str, ...]:
    """Catalogue query names, never a second collection of commands."""
    if (family := _family(profile)) is not None:
        return getattr(family, "IDENTITY_SUPPLEMENTS", ())
    return {
        **layer(Family.ARISTA, "read.hport").identity_supplements,
        **layer(Family.JUNIPER, "read.hport").identity_supplements,
    }.get(profile, ())


def supplement_identity(record: dict, query: str, output: str) -> None:
    patterns = {
        "switch": {"hostname": r"^SysName:[ \t]*(\S+)", "model": r"^System Type:[ \t]*(\S+)", "uptime": r"^System UpTime:[ \t]*(.+)$"},
        **layer(Family.ARISTA, "read.hport").supplement_identity,
        **layer(Family.JUNIPER, "read.hport").supplement_identity,
    }
    for field, pattern in patterns.get(query, {}).items():
        value = _one(output, pattern)
        if value:
            if record[field] and record[field] != value:
                raise IdentityError("identity_ambiguous")
            record[field] = value


def normalize_mac(value: str) -> str:
    """Normalize colon, hyphen, Cisco dotted and twelve-hex MAC spellings."""
    if not isinstance(value, str) or not re.fullmatch(
        r'(?:[0-9a-fA-F]{12}|(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}|'
        r'(?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4})', value
    ):
        raise ValueError('invalid MAC literal')
    digits = re.sub(r'[:.\-]', '', value).lower()
    return ':'.join(digits[index:index + 2] for index in range(0, 12, 2))


def normalize_port(value: str) -> dict:
    """Canonical comparison key plus explicit parent; logical units stay distinct.

    This is for correlating observed names, not authorizing command arguments.
    Aggregates across different vendors must not be merged by their numeric ID.
    `kind` is physical, aggregate, or other: a safe name that is not a physical
    port (Vlan10, Loopback0, mgmt0, irb.10) is returned unchanged as "other".
    """
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9:/.-]{0,63}', value):
        raise ValueError('invalid port name')
    aliases = {
        'gi': 'GigabitEthernet', 'gigabitethernet': 'GigabitEthernet',
        'fa': 'FastEthernet', 'fastethernet': 'FastEthernet',
        'te': 'TenGigabitEthernet', 'tengigabitethernet': 'TenGigabitEthernet',
        'twe': 'TwentyFiveGigE', 'twentyfivegige': 'TwentyFiveGigE',
        'fo': 'FortyGigabitEthernet', 'fortygigabitethernet': 'FortyGigabitEthernet',
        'hu': 'HundredGigE', 'hundredgige': 'HundredGigE',
        'tw': 'TwoGigabitEthernet', 'twogigabitethernet': 'TwoGigabitEthernet',
        'eth': 'Ethernet', 'et': 'Ethernet', 'ethernet': 'Ethernet',
        'po': 'Port-channel', 'port-channel': 'Port-channel',
        'ma': 'Management', 'management': 'Management',
        'lag': 'lag', 'ae': 'ae',
    }
    match = re.fullmatch(r'([A-Za-z-]+)([0-9]+(?:/[0-9]+){0,3})(\.[0-9]+)?', value)
    canonical = value
    aggregate = False
    kind = 'physical'
    if match and match[1].lower() in aliases:
        prefix = aliases[match[1].lower()]
        canonical = prefix + match[2] + (match[3] or '')
        aggregate = prefix in {'Port-channel', 'lag', 'ae'}
        kind = 'aggregate' if aggregate else 'other' if prefix == 'Management' else 'physical'
    elif not re.fullmatch(r'(?:[1-9][0-9]*(?::[1-9][0-9]*){0,2}|(?:ge|xe|et|fe|mge)-[0-9]+/[0-9]+/[0-9]+(?::[0-9]+)?(?:\.[0-9]+)?)', value):
        # Vlan10, Loopback0, mgmt0, irb.10 ...: safe but not a physical port; compare as written.
        return {'name': value, 'physical': value, 'unit': None, 'aggregate': False, 'kind': 'other'}
    parent, separator, unit = canonical.partition('.')
    return {'name': canonical, 'physical': parent, 'unit': int(unit) if separator else None, 'aggregate': aggregate, 'kind': kind}


# Explicit authorization/permission refusals of every CLI.
_PERMISSION = re.compile(
    r'(?mi)^[^\S\n]*(?:%\s*(?:Authorization failed|Authorization denied|Permission denied|Access denied)'
    r'|This user does not have permissions for this command'
    r'|error:\s*permission denied'
    r'|Line has invalid autocommand'
    r'|Error:\s*(?:Permission denied|You do not have))'
)
# IOS/IOS XE hide commands outside the read-only view behind a plain syntax error.
_IOS_INVALID_INPUT = re.compile(r'(?mi)^[^\S\n]*%\s*Invalid input')
_IOS_TACACS_DENIED = re.compile(r'(?mi)^[ \t]*Command authorization failed\.[ \t]*\r?$')
_UNSUPPORTED = re.compile(
    r'(?mi)^[^\S\n]*(?:Method is not implemented on this platform\.'
    r'|%{1,2}\s*(?:Unrecognized command|Incomplete command|Ambiguous command|Invalid command|Invalid input)'
    r'|error:\s*(?:unknown command|syntax error|the [a-z0-9-]+ subsystem is not running)'
    r'|Syntax error while parsing)'
)


# A protocol that is not configured answers with a plain notice (IOS "% BGP not active", EOS "% BGP inactive",
# EOS "! IPv6 routing not enabled", Junos "BGP is not running", "Spanning-tree is not enabled at global level"
# and "warning: lacp subsystem not running - not needed by configuration.").
_NOT_CONFIGURED = re.compile(r'(?mi)^[^\S\n]*(?:%\s*BGP (?:not active|inactive)\b|!\s*IPv6 routing not enabled\b|BGP is not running\b'
                             r'|%\s*OSPF3 process does not exist in vrf [A-Za-z0-9_.:-]+ at line [0-9]+[ \t]*$'
                             r'|%\s*(?:No VRF named [A-Za-z0-9_.:-]+|IP routing table vrf [A-Za-z0-9_.:-]+ does not exist)\.?[ \t]*$'
                             r'|Spanning-tree is not enabled at global level\b'
                             r'|%\s*Switch is not in mst mode\b'
                             r'|warning: [a-z0-9-]+ subsystem not running - not needed by configuration\b)')


# A final standalone prompt permits trailing blank lines. An appended prompt
# must end the capture without a following newline, as in 1fad86c.
_PAGER_MARK = r'(?:--More--|---\(more(?: [0-9]+%)?\)---)'
_PAGER = re.compile(r'(?i)' + _PAGER_MARK + r'[ \t\r]*+\Z')
_PRESS_PAGER = re.compile(r'(?i)Press <SPACE> to continue')


def _terminal_pager(output: str) -> bool:
    # Bound all searches to one line, including Press prompts with arbitrary
    # trailing words; repeated prefixes before later data remain linear.
    tail = output.rstrip(' \t\r\n')
    line = tail[tail.rfind('\n') + 1:]
    standalone = line.lstrip(' \t')
    if _PAGER.fullmatch(standalone) or (_PRESS_PAGER.match(standalone) and '\r' not in standalone):
        return True
    if '\n' in output[len(tail):]:
        return False
    # A carriage return is not a multiline anchor, but it ends the Press
    # grammar. Search only its final segment to avoid repeated-prefix scans.
    return _PAGER.search(line) is not None or _PRESS_PAGER.search(line[line.rfind('\r') + 1:]) is not None


def exos_exit_250(profile: str | None, rc: int | None, output: str, command: str | None = None) -> bool:
    return _family("exos").exos_exit_250(profile, rc, output, command)


def confirmed_bgp_disabled(output: str, profile: str | None, command: str | None) -> bool:
    """Match an entire qualified BGP summary reply, including its scope."""
    return (layer(Family.ARISTA, "read.hport").confirmed_bgp_disabled(output, profile, command)
            or layer(Family.JUNIPER, "read.hport").confirmed_bgp_disabled(output, profile, command))


# NX-OS does not know the commands of a feature that is off and names the whole command in its refusal (Nexus 9300v
# 9.3(12), exit status 16; a command above the role has another text and exit status 30). An unknown command is refused
# the same way, so only table reads that NX-OS has once the feature is on are listed.
_NXOS_FEATURE_READS = frozenset({
    'show bgp ipv4 unicast summary', 'show bgp ipv6 unicast summary', 'show ip ospf neighbors',
    'show ipv6 ospfv3 neighbors', 'show ip dhcp snooping binding',
})
_IOS_BGP_SUMMARY = 'show ip bgp summary'


def states_not_configured(profile: str | None, command: str | None) -> bool:
    """Whether a whole reply to this command can state that its function is not configured. Such a statement holds only
    without an error on stderr, so the transport watches the stderr of these reads (`engine._exec_read`)."""
    return (profile in {'cisco_ios', 'cisco_xe'} and command == _IOS_BGP_SUMMARY
            or profile == 'cisco_nxos' and command in _NXOS_FEATURE_READS
            or layer(Family.ARISTA, "read.hport").states_not_configured(profile, command)
            or layer(Family.JUNIPER, "read.hport").states_not_configured(profile, command))


def _cisco_not_configured(output: str, profile: str | None, command: str | None, rc: int | None) -> bool:
    if profile in {'cisco_ios', 'cisco_xe'}:
        return command == _IOS_BGP_SUMMARY and rc in (0, None) and output.strip() == '% BGP not active'
    return (profile == 'cisco_nxos' and command in _NXOS_FEATURE_READS and rc == 16
            and [line for line in output.splitlines() if line.strip()]
            == [f"Syntax error while parsing '{command}'", 'Cmd exec error.'])


def confirmed_not_configured(output: str, profile: str | None, command: str | None, rc: int | None) -> bool:
    """Match an entire reply, exit status included, by which the device states that the function read by `command` is
    not configured."""
    return (_cisco_not_configured(output, profile, command, rc)
            or layer(Family.ARISTA, "read.hport").confirmed_not_configured(output, profile, command, rc)
            or rc in (0, None) and layer(Family.JUNIPER, "read.hport").confirmed_not_configured(output, profile, command))


def output_status(output: str, *, rc: int | None = 0, truncated: bool = False, profile: str | None = None, command: str | None = None) -> str:
    """`truncated` is for a capture limit; a paged but complete capture is not truncated."""
    if truncated or _terminal_pager(output):
        return 'truncated'
    status = layer(Family.ARISTA, "read.hport").output_status(profile, output)
    if (status == 'permission_denied'
            or _PERMISSION.search(output)
            or profile in {'cisco_ios', 'cisco_xe'} and (_IOS_INVALID_INPUT.search(output) or _IOS_TACACS_DENIED.search(output))):
        return 'permission_denied'
    if _UNSUPPORTED.search(output) or status == 'unsupported':
        return 'unsupported'
    if (_NOT_CONFIGURED.search(output)
            or rc in (0, None) and confirmed_bgp_disabled(output, profile, command)
            or profile in {'cisco_ios', 'cisco_xe'} and command in {'show snmp', 'show snmp engineID'} and rc in (0, None)
            and output.strip() == '%SNMP agent not enabled'
            or layer(Family.JUNIPER, "read.hport").output_status(profile, rc, output) == 'not_applicable'):
        return 'not_applicable'
    if profile == 'cisco_nxos' and command and command.startswith(
            ('show spanning-tree mst', 'show lldp neighbors interface ', 'show cdp neighbors interface ')):
        answer = ' '.join(output.split())
        if rc == 244 and command == 'show spanning-tree mst' and answer == 'ERROR: Switch is not in mst mode Cmd exec error.':
            return 'not_applicable'
        if (rc == 244 and command.startswith('show lldp neighbors interface ')
                and answer == 'ERROR: No neighbour information Cmd exec error.'):
            return 'empty'
        if (rc in (0, None) and command.startswith('show cdp neighbors interface ')
                and answer == 'Note: CDP Neighbor entry not found'):
            return 'empty'
    if rc not in (0, None) and not exos_exit_250(profile, rc, output):
        return 'transport_error'
    return 'ok' if output.strip() else 'empty'


def response_envelope(profile: str, status: str, sources: list[dict], *, identity: dict | None = None,
                      warnings: list[str] | None = None, identity_coverage: bool = True) -> dict:
    """Identity coverage belongs to the `version` envelope only; other queries carry none. The envelope is the Core's;
    the role supplies the time of the capture."""
    from datetime import datetime, timezone
    return _response_envelope(profile, status, sources, identity=identity, warnings=warnings,
                              identity_coverage=identity_coverage, captured_at=datetime.now(timezone.utc).isoformat())


_EXPLICIT_RO_REFUSAL = r"(?:Authorization failed|Authorization denied|Permission denied|Access denied)"
_CISCO_RO_REFUSAL = re.compile(r"(?mi)^[ \t]*%[ \t]*" + _EXPLICIT_RO_REFUSAL + r"[^\r\n]*\r?$")
# IOS/IOS XE read-only views answer a hidden command with "% Invalid input".
_IOS_RO_REFUSAL = re.compile(r"(?mi)^[ \t]*%[ \t]*(?:Invalid input|" + _EXPLICIT_RO_REFUSAL + r")[^\r\n]*\r?$")


# IOS/IOS XE answer a command outside the account's view and a command the image does not have (a router image
# without switching commands) with the same line. The status stays permission_denied; the hint names both causes.
_IOS_REFUSED_OR_ABSENT = re.compile(r'(?mi)^[ \t]*(?:Line has invalid autocommand|%[ \t]*Invalid input)')
IOS_REFUSAL_HINT = ('The command was refused by the account or does not exist on this image'
                    ' (for example a router image without switching commands)')


def refusal_hint(profile: str | None, output: str, command: str | None = None) -> str | None:
    """Explains a permission_denied that may also mean the command is absent on this image."""
    if profile in {"cisco_ios", "cisco_xe"} and _IOS_REFUSED_OR_ABSENT.search(output):
        return IOS_REFUSAL_HINT
    return None


def permission_refused(profile: str, output: str, command: str | None = None) -> bool:
    """Extra RO-account refusals, scoped to the OS that emits them."""
    if profile in {"cisco_ios", "cisco_xe"}:
        return _IOS_RO_REFUSAL.search(output) is not None or _IOS_TACACS_DENIED.search(output) is not None
    if profile == "cisco_nxos":
        return _CISCO_RO_REFUSAL.search(output) is not None
    return (layer(Family.ARISTA, "read.hport").permission_refused(profile, output, _CISCO_RO_REFUSAL=_CISCO_RO_REFUSAL)
            or layer(Family.JUNIPER, "read.hport").permission_refused(profile, output))


_TEMPLATE_ERROR = re.compile(r"(?mi)^[ \t]*%[ \t]*(?:Incomplete command|Ambiguous command|Invalid command\b)[^\r\n]*\r?$")


def template_refused(profile: str, output: str, command: str | None = None) -> bool:
    """Command not accepted as written (template error or unsupported); not a permission refusal."""
    return (profile in {"cisco_ios", "cisco_xe", "cisco_nxos"} and _TEMPLATE_ERROR.search(output) is not None
            or layer(Family.ARISTA, "read.hport").template_refused(profile, output, _TEMPLATE_ERROR=_TEMPLATE_ERROR))
