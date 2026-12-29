"""Select interface and VLAN stanzas from a Cisco stream after full redaction."""

import re

from netops_core.formats import ContentBuilder
from netops_core.host import HostUnavailable

PLATFORMS = frozenset(('cisco_ios', 'cisco_xe', 'cisco_nxos'))
_INTERFACE = r'[A-Za-z][A-Za-z0-9./:-]{0,63}'
_VLAN_ID = r'[1-9][0-9]{0,3}'
_VLAN_LIST = rf'{_VLAN_ID}(?:-{_VLAN_ID})?(?:,{_VLAN_ID}(?:-{_VLAN_ID})?)*'
_ETHERNET = r'Ethernet[1-9][0-9]{0,3}(?:/[1-9][0-9]{0,3}){1,2}'
_NXOS_DEFAULTS_COMMAND = 'show running-config interface {} all'
_LINE_ENDING = re.compile(br'\r\n|[\r\n]')


_snapshot_budget = None


def bind(*, _budget):
    """Charge projections against the role's snapshot budget."""
    global _snapshot_budget
    _snapshot_budget = _budget


def _budget(staged):
    if _snapshot_budget is None:
        raise HostUnavailable("Helper configuration budget is not bound")
    return _snapshot_budget(staged)


def read_command(platform, section, include_all, include_defaults, redaction, view):
    """Validate selectors independently of the transport, with no free-form CLI."""
    error = f'config_platform_not_supported: {platform} '
    if type(section) is not str or len(section) > 74:
        raise ValueError(error + 'invalid configuration section')
    kind, _, name = section.partition(' ')
    if not (section in ('interface', 'vlan')
            or kind == 'interface' and re.fullmatch(_INTERFACE, name)
            or kind == 'vlan' and re.fullmatch(_VLAN_ID, name) and int(name) <= 4094):
        raise ValueError(error + 'use interface, interface NAME, vlan or vlan ID')
    if include_all is not False or redaction != 'full' or view != 'running':
        raise ValueError(error + 'section selection requires full redaction and include_all false')
    if include_defaults is False:
        return 'show running-config'
    if (include_defaults is True and platform == 'cisco_nxos' and kind == 'interface'
            and re.fullmatch(_ETHERNET, name)):
        return _NXOS_DEFAULTS_COMMAND.format(name)
    raise ValueError(error + 'defaults are available for a named NX-OS Ethernet interface')


def nxos_defaults_command(command):
    return re.fullmatch(_NXOS_DEFAULTS_COMMAND.format(_ETHERNET), command) is not None


def _contains_vlan(vlans, name):
    wanted = int(name)
    for item in vlans.split(','):
        first, _, last = item.partition('-')
        if int(first) <= wanted <= int(last or first):
            return True
    return False


def _lines(content):
    """Iterate physical lines with bounded buffering for LF, CRLF and CR captures."""
    pending = b''
    previous_cr = False
    for chunk in content.chunks:
        if previous_cr and chunk.startswith(b'\n'):
            chunk = chunk[1:]
        data = pending + chunk
        start = 0
        for ending in _LINE_ENDING.finditer(data):
            yield data[start:ending.start()].decode('ascii')
            start = ending.end()
        pending = data[start:]
        previous_cr = data.endswith(b'\r')
    if pending:
        yield pending.decode('ascii')


def select(content, platform, section, forbidden):
    """Copy visible stanzas and their indented redaction markers."""
    kind, _, name = section.partition(' ')
    # The IOS/XE redactor has already validated any qualifier after the interface name.
    qualifier = r'(?: .+)?' if platform in ('cisco_ios', 'cisco_xe') else ''
    header = re.compile(rf'interface ({_INTERFACE}){qualifier}' if kind == 'interface'
                        else 'vlan (' + _VLAN_LIST + ')')
    out = ContentBuilder(content.total, forbidden)
    matches = 0
    selected = False
    try:
        _budget(content.memory_bytes + content.total)
        for line in _lines(content):
            body = line.rstrip(' ')
            if not body:
                continue
            if body.startswith(' '):
                if selected and body.strip() != '!':
                    out.add(line + '\n')
                continue
            if body == '!' and platform == 'cisco_nxos':
                continue  # a comment in NX-OS does not close an indented stanza
            # Every top-level line, including an opaque marker, ends the previous stanza.
            match = header.fullmatch(body)
            selected = bool(match and (not name or (name.casefold() == match[1].casefold()
                            if kind == 'interface' else _contains_vlan(match[1], name))))
            if selected:
                matches += 1
                out.add(line + '\n')
        return out.finish(), matches
    finally:
        out.close()
