"""Cisco operational boot, storage, license and supervisor records."""
from __future__ import annotations

import re


BOOT_URL = re.compile(r'(\b[a-zA-Z][a-zA-Z0-9+.-]*://)((?:(?!;[a-zA-Z][a-zA-Z0-9+.-]*://)\S)*)')
BOOT_AUTHORITY = re.compile(r'[^/?#]*')
FLASH_ALIAS = re.compile(r'(?:(?:stby-|slave|(?:slave)?sup-)?(?:boot)?flash(?:-?\d+(?:-\d+)?)?'
                         r'|(?:stby-|slave)?(?:disk|slot)\d+(?:-\d+-\d+|:\d+)?'
                         # IOL keeps its local storage in the host directory listed as `unix:` (measured IOL XE 17.18).
                         r'|unix):#?')
OTHER_DISK_ALIAS = re.compile(r'(?:stby-)?(?:crashinfo|usbflash|usb|harddisk|core|webui)(?:-?\d+(?:-\d+)?)?:')


def redact_boot_urls(text):
    """Boot and config-file variables can include user information in a device URL."""
    def redact(match):
        scheme, body = match.groups()
        authority = BOOT_AUTHORITY.match(body)[0]
        # A username can appear alone in the authority. Match the last @ for
        # legacy password fields that the device prints with raw @ or /.
        if re.match(r'[^:@;\[\]]+:', authority) and not re.fullmatch(r'[^:@]+:\d+', authority):
            _, separator, rest = body.rpartition('@')
        else:
            _, separator, host = authority.rpartition('@')
            rest = host + body[len(authority):]
        return scheme + ('[REDACTED]@' + rest if separator else body)

    return BOOT_URL.sub(redact, text)


def boot(table, text):
    from . import tables as t

    # Catalyst 2960 splits these labels across two lines. Keep evidence line numbers.
    for first, second in (('NVRAM/Config file', 'buffer size'), ('Timeout for Config', 'Download'),
                          ('Config Download', 'via DHCP')):
        text = re.sub(rf'(?im)^[ \t]*({first})[ \t]*\r?\n[ \t]+({second}[ \t]*:)', r'\n\1 \2', text)

    phase = 'configured'
    supervisor = None
    path_target = None
    headings = {'Current Boot Variables:': 'current', 'Boot Variables on next reload:': 'next_reload'}
    seen_phases = set()
    grub = False

    def handle(raw, value):
        nonlocal phase, supervisor, path_target, grub
        # IOSv and IOSvL2 append a virtual-platform loader block after the boot variables (measured 15.9(3)M12, 15.2).
        if value == 'IOSv GRUB info:':
            grub, path_target = True, None
            return []
        if grub and (raw[:1].isspace() or re.fullmatch(r'GRUB multiboot info:|Linker:|Router memory: .+', value)):
            return []
        if (path_target is not None and raw[:1].isspace()
                and re.fullmatch(r'(?:[\w.-]+:[^\s;]+;?)+', value)):
            if isinstance(path_target, dict):
                path_target['value'] = ';'.join(filter(None, (path_target['value'].rstrip(';'), value)))
            return []
        path_target = None
        if value in headings:
            phase, supervisor = headings[value], None
            seen_phases.add(phase)
            return []
        if re.fullmatch(r'sup-\d+|Switch \d+', value):
            supervisor = value
            return []
        match = re.fullmatch(r'(?:(Standby) )?(?:(BOOT|NXOS|system|kickstart|BOOTLDR) variable\s*=|'
                             r'(BOOT) path-list\s*:)\s*(.*)', value)
        if match:
            path_target = t.record(table, phase=phase, supervisor='standby' if match[1] else supervisor,
                                   variable=(match[2] or match[3]).lower(), value=match[4])
            return path_target
        match = re.fullmatch(r'(?:(Standby) )?(BOOT|CONFIG_FILE|BOOTLDR|WARM_REBOOT) variable does not exist', value)
        if match:
            # An unset BOOT variable is an observed state: the device boots the first image it finds.
            path_target = None
            if match[2] != 'BOOT':
                return []
            return t.record(table, phase=phase, supervisor='standby' if match[1] else supervisor,
                            variable='boot', value=None)
        match = re.fullmatch(r'(?:(Standby) )?Configuration register is (0x[\da-fA-F]+)(?: \(will be (0x[\da-fA-F]+) at next reload\))?', value)
        if match:
            slot = 'standby' if match[1] else supervisor
            rows = [t.record(table, phase=phase, supervisor=slot, variable='configuration_register', value=match[2])]
            if match[3]:
                rows.append(t.record(table, phase='next_reload', supervisor=slot,
                                     variable='configuration_register', value=match[3]))
            return rows
        match = re.fullmatch(r'(Manual Boot\s*[:=]|MANUAL_BOOT variable\s*=|Boot POAP)\s*'
                             r'(yes|no|0|1|Enabled|Disabled)?', value, re.I)
        if match:
            variable = 'manual_boot' if match[1].lower().startswith('manual') else 'poap'
            if variable == 'poap' and not match[2]:
                return None
            setting = (match[2] or '').lower()
            return t.record(table, phase=phase, supervisor=supervisor, variable=variable,
                            value={'0': 'no', '1': 'yes'}.get(setting, setting))
        if re.fullmatch(r'(?:Standby )?(?:Current )?CONFIG_FILE variable\s*=.*|'
                        r'(?:Standby )?BOOTLDR variable does not exist|Standby is up|'
                        r'Standby has \d+K/\d+K bytes of memory\.|No module boot variable set|'
                        r'(?:Config file|Private Config file|Enable Break|HELPER path-list|Auto upgrade|'
                        r'Auto upgrade path|NVRAM/Config file buffer size|Timeout for Config Download|'
                        r'Config Download via DHCP|Boot Mode|iPXE Timeout)\s*[:=].*', value, re.I):
            if re.match(r'(?:(?:Standby |Current )*CONFIG_FILE variable|Config file|Private Config file|'
                        r'HELPER path-list|Auto upgrade path)\s*[:=]', value, re.I):
                path_target = False
            return []
        return None

    rows, unknown = t.scan(text, handle)
    if not any(row['variable'] in {'boot', 'nxos', 'system', 'kickstart'} for row in rows):
        unknown.append({'line': 1, 'text': 'Boot image variable is missing'})
    if seen_phases and (seen_phases != {'current', 'next_reload'} or any(
            phase not in {row['phase'] for row in rows if row['variable'] in {'boot', 'nxos', 'system', 'kickstart'}}
            for phase in seen_phases)):
        unknown.append({'line': 1, 'text': 'Current or next-reload boot image is missing'})
    return rows, unknown


def ios_flash(table, text):
    from . import tables as t

    header = False

    def handle(raw, value):
        nonlocal header
        if re.fullmatch(r'File Systems:|Size\(b\)\s+Free\(b\)\s+Type\s+Flags\s+Prefixes', value):
            header |= value.startswith('Size')
            return []
        match = re.fullmatch(r'(?:\*\s*)?(\d+|-)\s+(\d+|-)\s+(\w+)\s+(ro|rw|wo)\s+(\S+:#?'
                             r'(?:\s+\S+:#?)*)', value)
        if not match or not header:
            return None
        aliases = match[5].split()
        if not any(FLASH_ALIAS.fullmatch(alias) for alias in aliases):
            if match[3] in ('disk', 'flash') and not all(OTHER_DISK_ALIAS.fullmatch(alias) for alias in aliases):
                return None
            return []
        total, free = [None if cell == '-' else int(cell) for cell in match.group(1, 2)]
        if total is not None and free is not None and free > total:
            return None
        return t.record(table, filesystem=aliases[0], aliases=aliases,
                        total_bytes=total, free_bytes=free,
                        used_bytes=total - free if total is not None and free is not None else None)

    rows, unknown = t.scan(text, handle)
    if not rows:
        unknown.append({'line': 1, 'text': 'No flash filesystem was identified'})
    return rows, unknown


def nxos_flash(table, text):
    from . import tables as t

    usage = False
    counters = {}

    def handle(raw, value):
        nonlocal usage
        if re.fullmatch(r'Usage for bootflash:(?://(?:sup-local)?/?)?', value) and not usage:
            usage = True
            return []
        if not usage and re.fullmatch(r'\d+\s+[A-Z][a-z]{2}\s+\d+\s+(?:\d\d:\d\d:\d\d\s+\d{4}|\d{4}\s+\d\d:\d\d:\d\d)\s+.+', value):
            return []
        match = re.fullmatch(r'(\d+) bytes (used|free|total)', value)
        if match and usage and match[2] not in counters:
            counters[match[2]] = int(match[1])
            return []
        return None

    _, unknown = t.scan(text, handle)
    if counters.keys() != {'free', 'used', 'total'} or counters['free'] + counters['used'] != counters['total']:
        unknown.append({'line': 1, 'text': 'Incomplete or inconsistent bootflash byte counts'})
        return [], unknown
    return [t.record(table, filesystem='bootflash:', **{key + '_bytes': value for key, value in counters.items()})], unknown


def ios_license(table, text):
    from . import tables as t

    current = None
    summary = {}
    rows = []

    def handle(raw, value):
        nonlocal current
        match = re.fullmatch(r'Feature:\s*(\S+)\s+Period left:\s*(.+)', value)
        if match:
            summary[match[1]] = match[2]
            return []
        match = re.fullmatch(r'Index:?\s+(\d+)(?:\s+Feature:\s+(\S+)(?:\s+Version:\s*\S+)?)', value)
        if match:
            current = t.record(table, feature=match[2], index=int(match[1]), remaining=summary.get(match[2]))
            rows.append(current)
            return []
        match = re.fullmatch(r'(License Type|License State|(?:Evaluation |Use )?[Pp]eriod left|Expiry Date)\s*:\s*(.+)', value)
        if match and current is not None:
            field = {'License Type': 'license_type', 'License State': 'state', 'Expiry Date': 'expires'}.get(match[1], 'remaining')
            current[field] = match[2]
            return []
        match = re.fullmatch(r'<+\s+\S+ is not In,\s*Use Period left:\s*(.+)', value)
        if match and current is not None:
            current['remaining'] = match[1]
            return []
        if current is not None and re.fullmatch(r'(?:Evaluation total period|Period [Uu]sed|License Count|License Priority|'
                                                r'License Addition|Comment|Store Index|Store Name):.*|'
                                                r'<+\s+\S+ is not In,\s*(?:Use Period left: .*)?', value):
            return []
        return None

    _, unknown = t.scan(text, handle)
    if not rows or any(row['state'] is None or row['license_type'] is None for row in rows):
        unknown.append({'line': 1, 'text': 'Incomplete feature license entry'})
    return rows, unknown


def nxos_license(table, text):
    from . import tables as t

    def handle(raw, value):
        if re.fullmatch(r'Feature\s+Ins\s+Lic\s+Status\s+Expiry Date\s+Comments|Count', value):
            return []
        match = re.fullmatch(r'(\S+)\s+(Yes|No)\s+(?:\d+|-)\s+(In use|Unused|Expired)'
                             r'(?:\s+(\d{1,2} [A-Za-z]{3} \d{4}|\d{4}-\d\d-\d\d|never)(?=\s|$))?'
                             r'(?:\s+(?:-\s+)?(.+))?', value, re.I)
        if match:
            return t.record(table, feature=match[1], installed=match[2].lower() == 'yes',
                            state=match[3], expires=match[4], comment=None if match[5] == '-' else match[5])
        return None

    return t.scan(text, handle)


def ios_redundancy(table, text):
    from . import tables as t

    row = {}
    labels = {'my state': 'local_state', 'peer state': 'peer_state', 'Mode': 'hardware_mode',
              'Redundancy Mode (Configured)': 'configured_mode', 'Redundancy Mode (Operational)': 'operational_mode',
              'Communications': 'communications'}

    def handle(raw, value):
        key, sep, body = value.partition('=')
        key, body = key.strip(), body.strip()
        if sep and key in labels and body and labels[key] not in row:
            row[labels[key]] = re.sub(r'^\d+\s*-\s*', '', body) if key in ('my state', 'peer state') else body
            return []
        if sep and key in {'Unit', 'Unit ID', 'Redundancy State', 'Maintenance Mode', 'Split Mode',
                           'Manual Swact', 'client count', 'client_notification_TMR', 'keep_alive TMR',
                           'keep_alive count', 'keep_alive threshold', 'RF debug mask'}:
            return []
        return None

    _, unknown = t.scan(text, handle)
    required = set(labels.values())
    if row.get('hardware_mode') == 'Simplex' and not {'configured_mode', 'operational_mode'} & row.keys():
        # A simplex IOSv prints no configured or operational redundancy mode (measured 15.9(3)M12).
        required -= {'configured_mode', 'operational_mode'}
    if required - row.keys():
        unknown.append({'line': 1, 'text': 'Redundancy states or modes are missing'})
    return ([t.record(table, **row)] if row else []), unknown


def nxos_redundancy(table, text):
    from . import tables as t

    row = {}
    role = None

    def handle(raw, value):
        nonlocal role
        match = re.fullmatch(r'(This|Other) supervisor \((sup-\d+)\)', value)
        if match:
            role = 'local' if match[1] == 'This' else 'peer'
            row[role + '_supervisor'] = match[2]
            return []
        if value == 'Redundancy mode':
            return []
        match = re.fullmatch(r'(administrative|operational):\s*(.+)', value)
        if match and role is None:
            row[{'administrative': 'configured_mode', 'operational': 'operational_mode'}[match[1]]] = match[2]
            return []
        match = re.fullmatch(r'(Redundancy state|Supervisor state|Internal state):\s*(.+)', value)
        if match and role:
            field = {'Redundancy state': '_state', 'Supervisor state': '_supervisor_state',
                     'Internal state': '_internal_state'}[match[1]]
            row[role + field] = match[2]
            return []
        if re.fullmatch(r'(?:System start time|System uptime|Kernel uptime|Active supervisor uptime):\s*.+', value):
            return []
        return None

    _, unknown = t.scan(text, handle)
    if not {'local_state', 'peer_state', 'local_internal_state', 'peer_internal_state',
            'configured_mode', 'operational_mode'} <= row.keys():
        unknown.append({'line': 1, 'text': 'Local or peer supervisor evidence is incomplete'})
    return ([t.record(table, **row)] if row else []), unknown


def stack_power(table, text):
    from . import tables as t

    stacks = {}
    counts = {}
    current = None
    member = None

    def handle(raw, value):
        nonlocal current, member
        if re.fullmatch(r'Power Stack\s+Stack\s+Stack\s+Total\s+Rsvd\s+Alloc\s+(?:Unused|Sw_Avail)\s+Num\s+Num|'
                        r'Name\s+Mode\s+Topol[o]?gy\s+Pwr\(W\)(?:\s+Pwr\(W\)){3}\s+SW\s+PS', value):
            return []
        match = re.fullmatch(r'(\S+)\s+(SP-\w+)\s+(\S+)' + r'\s+(\d+)' * 6, value)
        if match and match[1] not in stacks:
            total, reserved, allocated, available, members, supplies = map(int, match.groups()[3:])
            counts[match[1]] = members
            stacks[match[1]] = t.record(table, name=match[1], mode=match[2], topology=match[3], total_watts=total,
                                        reserved_watts=reserved, allocated_watts=allocated, available_watts=available,
                                        power_supplies=supplies, members=[])
            return []
        match = re.fullmatch(r'Power stack name:\s+(\S+)', value, re.I)
        if match:
            current, member = stacks.get(match[1]), None
            return [] if current is not None else None
        if current is None:
            return None
        match = re.fullmatch(r'Stack (mode|topology):\s+(.+)', value, re.I)
        if match:
            current[match[1].lower()] = match[2]
            return []
        match = re.fullmatch(r'Switch\s+(\d+):', value)
        if match:
            member = {'switch': int(match[1])}
            current['members'].append(member)
            return []
        match = re.fullmatch(r'(Power budget|Power allocated|Low port priority value|High port priority value|'
                             r'Switch priority value|Port [12] status|Neighbor on port [12]):\s+(.+)', value)
        if match and member is not None:
            key = match[1].lower().replace(' ', '_')
            if key not in member:
                member[key] = int(match[2]) if match[2].isdecimal() else match[2]
                return []
        return None

    _, unknown = t.scan(text, handle)
    if not stacks or any(len(row['members']) != counts[name] or any(
            not {'power_budget', 'power_allocated', 'port_1_status', 'port_2_status'} <= member.keys()
            for member in row['members']) for name, row in stacks.items()):
        unknown.append({'line': 1, 'text': 'StackPower member count or details are incomplete'})
    return list(stacks.values()), unknown


def stackwise_virtual_links(table, text):
    from . import tables as t

    header = False
    switch = link = None

    def handle(raw, value):
        nonlocal header, switch, link
        if re.fullmatch(r'Stackwise Virtual Link\(SVL\) Information:|Flags:|Link Status|Protocol Status|'
                        r'U-Up D-Down|S-Suspended P-Pending E-Error T-Timeout R-Ready|'
                        r's-Suspended P-Bundled E-Error D-Down R-RLayer3 I-Indiv', value):
            return []
        if re.fullmatch(r'Switch\s+SVL\s+Ports\s+Link-Status\s+Protocol-Status', value):
            header = True
            switch = link = None
            return []
        match = re.fullmatch(r'(?:(\d+)\s+(\d+)\s+)?(\S+)\s+([UD])\s+([SsPERTDI])', value)
        if not header or not match:
            switch = link = None
            return None
        if match[1]:
            switch, link = int(match[1]), int(match[2])
        elif switch is None or not raw[:1].isspace():
            return None
        return t.record(table, switch=switch, link=link, interface=t.port(match[3]),
                        link_state={'U': 'up', 'D': 'down'}[match[4]], protocol_status=match[5])

    rows, unknown = t.scan(text, handle)
    if not rows:
        unknown.append({'line': 1, 'text': 'StackWise Virtual link rows are missing'})
    return rows, unknown


def nxos_reset_history(table, text):
    from . import tables as t

    modules = {}
    resets = None
    event = None
    evidence = []

    def handle(raw, value):
        nonlocal resets, event
        match = re.fullmatch(r'----- reset reason for (Supervisor-)?module (\d+)'
                             r'(?: \(from Supervisor in slot (\d+)\))? ---', value)
        if match:
            module = int(match[2])
            event = None
            if module in modules:
                resets = None
                return None
            resets = []
            modules[module] = (resets, bool(match[1] or match[2] == match[3]))
            return []
        match = re.fullmatch(r'(\d+)\) (No time|At .+)', value)
        if match and resets is not None:
            event = {'index': int(match[1]), 'time': match[2]}
            resets.append(event)
            evidence.append(event)
            return []
        match = re.fullmatch(r'(Reason|Service|Version):\s*(.*)', value)
        if match and event is not None and match[1].lower() not in event:
            event[match[1].lower()] = match[2]
            return []
        return None

    _, unknown = t.scan(text, handle)
    if not modules or any(not resets or [row['index'] for row in resets] != list(range(1, len(resets) + 1))
                          for resets, _ in modules.values()) or any('reason' not in row for row in evidence):
        unknown.append({'line': 1, 'text': 'Incomplete NX-OS supervisor reset history'})
    return [
        t.record(table, module=module, supervisor=supervisor,
                 resets=[row for row in resets if row['time'] != 'No time'])
        for module, (resets, supervisor) in modules.items()
    ], unknown


def add_reset_history(status, history):
    """Attach reset history by reported slot for supervisors present in the status."""
    status['sources'].extend(history['sources'])
    if history['coverage']['complete']:
        by_slot = {row['module']: row['resets'] for row in history['records'] if row['supervisor']}
        for row in status['records']:
            for role in ('local', 'peer'):
                if role == 'peer' and row['peer_state'] == 'N/A':
                    continue
                slot = row.get(role + '_supervisor')
                if slot and int(slot.removeprefix('sup-')) in by_slot:
                    row[role + '_resets'] = by_slot[int(slot.removeprefix('sup-'))]
    if not all('local_resets' in row and (row['peer_state'] == 'N/A' or 'peer_resets' in row)
               for row in status['records']):
        status.update(status='incomplete', ok=False)
        status['coverage']['complete'] = False
        status['warnings'].append('supervisor_reset_history_incomplete')
    return status


def xe_license_summary(table, text):
    from . import tables as t

    heading = False

    def handle(raw, value):
        nonlocal heading
        if re.fullmatch(r'Account Information:|(?:Smart|Virtual) Account:.*|License Usage:', value):
            return []
        if re.fullmatch(r'License\s+Entitlement Tag\s+Count Status', value, re.I):
            heading = True
            return []
        match = re.fullmatch(r'(.+?)\s+\(([^)]+)\)\s+(\d+)\s+(IN USE|NOT IN USE|NOT AUTHORIZED)', value)
        if match and heading:
            return t.record(table, feature=match[1], entitlement=match[2], count=int(match[3]), state=match[4])
        return None

    rows, unknown = t.scan(text, handle)
    if not heading:
        unknown.append({'line': 1, 'text': 'Smart Licensing usage heading is missing'})
    return rows, unknown
