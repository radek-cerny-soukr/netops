"""Small text adapters above the canonical query catalogue; no transport or CLI list."""
from __future__ import annotations

import re
from functools import cache
from threading import RLock

from netops_core import registry
from netops_core.api import Family
from netops_core.domain import Role
from netops_core.registry import layer
from netops_core.read.normalization import (  # noqa: F401  (the same code of the Core, under the names this module has always had)
    IDENTITY_FIELDS, IdentityError, RESULT_STATES, _one, _optional, counter_delta, source_record,
    response_envelope as _response_envelope,
)


# This file also runs without its package, so it cannot import Helper's deferred module.
_lock = RLock()
_family_rules = None


def _hfam():
    global _family_rules
    if _family_rules is None:
        with _lock:
            if _family_rules is None:
                _family_rules = registry.layer(Family.CISCO, "read.hfam")
    return _family_rules


def __getattr__(name):
    with _lock:
        if name in globals():
            return globals()[name]
        if name == "_PERMISSION":
            return _refusal_patterns()[0]
        if name == "_UNSUPPORTED":
            return _refusal_patterns()[1]
        if name == "is_ios_xe":
            value = layer(Family.CISCO, "identity.cisco_identity").is_ios_xe
        elif name in ("_CISCO_RO_REFUSAL", "IOS_REFUSAL_HINT"):
            value = getattr(_hfam(), "normalization__" + name)
        elif name == "IDENTITY_PROFILES":
            value = frozenset({
                "exos", *_hfam().normalization__IDENTITY_PROFILES, "arista_eos",
                "juniper_junos", "juniper_junos_els", "linux", "fabric_engine",
            })
        else:
            raise AttributeError(name)
        globals()[name] = value
        return value


SWITCH_ENGINE_PROFILE = "exos"

# Platforms whose identity is read by a layer of their plugin.
PLUGIN_LAYERS = {"linux": "read.identity_linux", "exos": "read.identity_exos"}


def _family(profile):
    from . import plugin_host
    return plugin_host.family_layer(profile, PLUGIN_LAYERS[profile]) if profile in PLUGIN_LAYERS else None


def parse_identity(profile: str, output: str, warnings: list[str] | None = None) -> dict:
    """Require an OS signature and version; read model, serial and uptime as data only.

    Only the operating system is verified. The hardware model never decides
    whether a device may be read; an unreadable model is reported by the caller.
    """
    record = dict.fromkeys(IDENTITY_FIELDS)
    family = _family(profile)
    if family is not None:
        family.read_identity(record, output, warnings)
    elif (identity := _hfam().normalization__parse_identity(profile, output, warnings)) is not None:
        record = identity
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


@cache
def _refusal_patterns():
    """Compile the shared CLI classifiers on first use, including unlabelled captures."""
    transport = layer(registry.role_family(SWITCH_ENGINE_PROFILE, Role.HELPER), "read.transport_exos")
    permission = re.compile(
        r'(?mi)^[^\S\n]*(?:%\s*(?:Authorization failed|Authorization denied|Permission denied|Access denied)'
        rf'|{transport.PERMISSION_PREFIX}'
        r'|error:\s*permission denied'
        r'|Line has invalid autocommand'
        r'|Error:\s*(?:Permission denied|You do not have))'
    )
    unsupported = re.compile(
        rf'(?mi)^[^\S\n]*(?:{transport.UNSUPPORTED_PREFIX}'
        r'|%{1,2}\s*(?:Unrecognized command|Incomplete command|Ambiguous command|Invalid command|Invalid input)'
        r'|error:\s*(?:unknown command|syntax error|the [a-z0-9-]+ subsystem is not running)'
        r'|Syntax error while parsing)'
    )
    return permission, unsupported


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
    return _family(SWITCH_ENGINE_PROFILE).exos_exit_250(profile, rc, output, command)


def confirmed_bgp_disabled(output: str, profile: str | None, command: str | None) -> bool:
    """Match an entire qualified BGP summary reply, including its scope."""
    return (layer(Family.ARISTA, "read.hport").confirmed_bgp_disabled(output, profile, command)
            or layer(Family.JUNIPER, "read.hport").confirmed_bgp_disabled(output, profile, command))


def states_not_configured(profile: str | None, command: str | None) -> bool:
    """Whether a whole reply to this command can state that its function is not configured. Such a statement holds only
    without an error on stderr, so the transport watches the stderr of these reads (`engine._exec_read`)."""
    return (_hfam().normalization__states_not_configured(profile, command)
            or layer(Family.ARISTA, "read.hport").states_not_configured(profile, command)
            or layer(Family.JUNIPER, "read.hport").states_not_configured(profile, command))


def confirmed_not_configured(output: str, profile: str | None, command: str | None, rc: int | None) -> bool:
    """Match an entire reply, exit status included, by which the device states that the function read by `command` is
    not configured."""
    return (_hfam().normalization__confirmed_not_configured(output, profile, command, rc)
            or layer(Family.ARISTA, "read.hport").confirmed_not_configured(output, profile, command, rc)
            or rc in (0, None) and layer(Family.JUNIPER, "read.hport").confirmed_not_configured(output, profile, command))


def output_status(output: str, *, rc: int | None = 0, truncated: bool = False, profile: str | None = None, command: str | None = None) -> str:
    """`truncated` is for a capture limit; a paged but complete capture is not truncated."""
    if truncated or _terminal_pager(output):
        return 'truncated'
    status = layer(Family.ARISTA, "read.hport").output_status(profile, output)
    permission, unsupported = _refusal_patterns()
    if (status == 'permission_denied'
            or permission.search(output)
            or _hfam().invalid_input(profile, output)):
        return 'permission_denied'
    if unsupported.search(output) or status == 'unsupported':
        return 'unsupported'
    if (_NOT_CONFIGURED.search(output)
            or rc in (0, None) and confirmed_bgp_disabled(output, profile, command)
            or _hfam().snmp_disabled(profile, command, rc, output)
            or layer(Family.JUNIPER, "read.hport").output_status(profile, rc, output) == 'not_applicable'):
        return 'not_applicable'
    if (answer := _hfam().normalization__output_status(output, rc=rc, truncated=truncated, profile=profile,
                                                      command=command)) is not None:
        return answer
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


def refusal_hint(profile: str | None, output: str, command: str | None = None) -> str | None:
    """Explains a permission_denied that may also mean the command is absent on this image."""
    return _hfam().normalization__refusal_hint(profile, output, command)


def permission_refused(profile: str, output: str, command: str | None = None) -> bool:
    """Extra RO-account refusals, scoped to the OS that emits them."""
    if (refused := _hfam().normalization__permission_refused(profile, output, command)) is not None:
        return refused
    return (layer(Family.ARISTA, "read.hport").permission_refused(
                profile, output, _CISCO_RO_REFUSAL=_hfam().normalization___CISCO_RO_REFUSAL)
            or layer(Family.JUNIPER, "read.hport").permission_refused(profile, output))


_TEMPLATE_ERROR = re.compile(r"(?mi)^[ \t]*%[ \t]*(?:Incomplete command|Ambiguous command|Invalid command\b)[^\r\n]*\r?$")


def template_refused(profile: str, output: str, command: str | None = None) -> bool:
    """Command not accepted as written (template error or unsupported); not a permission refusal."""
    return (_hfam().normalization__template_refused(profile, output, command)
            or layer(Family.ARISTA, "read.hport").template_refused(profile, output, _TEMPLATE_ERROR=_TEMPLATE_ERROR))
