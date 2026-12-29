"""Port VLAN membership from existing, explicitly enabled read-only queries."""
from __future__ import annotations

import re

from netops_core.api import Family
from netops_core.registry import layer
from . import deferred, plugin_host


@deferred.once
def _ar():
    return layer(Family.ARISTA, "read.hport")


@deferred.once
def _ju():
    return layer(Family.JUNIPER, "read.hport")


@deferred.once
def _cs():
    from . import port_errors  # noqa: F401  (binds the shared parsers of the role to the layer)
    return layer(Family.CISCO, "read.hport")


@deferred.once
def _campus():
    return frozenset({*_cs().port_vlan___campus(), *_ar().CAMPUS})


@deferred.once
def _bindings():
    return {**_cs().port_vlan___bindings(), **dict.fromkeys(_ar().CAMPUS, 'interfaces_trunk'),
            **_ju().port_vlan_BINDINGS,
            'exos': 'vlan_detail'}


@deferred.once
def _status_joins():
    return {**_cs().port_vlan___status_joins(),
            **_ar().port_vlan_read, **_ju().port_vlan_read}


# Platforms whose membership parser is a layer of their plugin.
PLUGIN_LAYERS = {'exos': 'read.port_vlan_exos'}
FIELDS = ('port', 'mode', 'access_vlan', 'native_vlan', 'tagged_vlans', 'oper_status')


def _family(profile):
    return plugin_host.family_layer(profile, PLUGIN_LAYERS[profile]) if profile in PLUGIN_LAYERS else None


def row(name, mode='unknown', access=None, native=None, tagged=None, status=None):
    return dict(zip(FIELDS, (name, mode, access, native, tagged, status)))


def vlan_list(value):
    """Allowed VLANs, bounded by the 802.1Q VLAN space, including wrapped lists."""
    value = re.sub(r'\s+', '', value).lower()
    if value in ('none', '--'):
        return []
    if value == 'all':
        return list(range(1, 4095))
    found = set()
    for item in value.split(','):
        match = re.fullmatch(r'(\d+)(?:-(\d+))?', item)
        if not match:
            raise ValueError('invalid VLAN list')
        low, high = int(match[1]), int(match[2] or match[1])
        if not 1 <= low <= high <= 4094:
            raise ValueError('invalid VLAN range')
        found.update(range(low, high + 1))
    return sorted(found)


def campus_interfaces(text):
    from . import tables
    records, unknown = tables.status_table(text)
    # Preserve the routed cell, which the general interface schema cannot express.
    routed = set()
    starts = None
    for raw in text.splitlines():
        if re.match(r'Port\s+Name\s+Status\s+Vlan\s+Duplex\s+Speed', raw.strip()):
            starts = tables.columns(raw, 'Name', 'Status', 'Vlan', 'Duplex', 'Speed')
        elif starts and tables.cut(raw, starts, 2) == 'routed':
            routed.add(tables.port(raw[:starts[0]].strip()))
    result = []
    for item in records:
        mode = ('routed' if item['name'] in routed else 'access' if item['vlan_id'] is not None
                else 'trunk' if item['trunk'] else 'unknown')
        result.append(row(item['name'], mode, access=item['vlan_id'],
                          tagged=[] if mode in ('access', 'routed') else None, status=item['oper_status']))
    return result, unknown


def trunks(text):
    from . import tables
    ports, allowed, native = {}, {}, {}
    section, previous = None, None

    def handle(raw, value):
        nonlocal section, previous
        if re.match(r'Port\s+', value, re.I):
            previous = None
            lower = value.lower()
            section = ('native' if 'native' in lower else 'allowed' if re.search(r'vlans? allowed(?: on trunk)?$', lower)
                       else 'other' if any(word in lower for word in ('active', 'forwarding', 'err-disabled', 'pruned')) else None)
            return [] if section else None
        if value in ('Vlan                  Channel', 'Vlan', 'Channel'):
            return []
        fields = value.split()
        try:
            name = tables.port(fields[0])
        except ValueError:
            name = None
        if len(fields) == 1:
            name = None
        if section == 'native' and name:
            match = re.search(r'\b(trunking|not-trunking|down|up)\b', value, re.I)
            # NX-OS puts native VLAN before status, IOS/EOS after it.
            number = fields[1] if fields[1].isdigit() else fields[-1]
            if not match or tables.vlan(number) is None:
                return None
            native[name] = int(number)
            ports[name] = row(name, 'trunk', status='up' if match[1].lower() in ('trunking', 'up') else 'down')
            return []
        if section in ('allowed', 'other'):
            if name:
                previous = name
                cell = value[len(fields[0]):].strip()
            elif previous and (re.fullmatch(r'[\d,\s-]+', value) or section == 'other' and value == 'none'):
                # NX-OS can wrap the empty forwarding list below its VTP notice.
                name, cell = previous, value
            else:
                return None
            if _cs().port_vlan__trunks__handle(section, cell):
                return []
            numbers = vlan_list(cell.rstrip(','))
            if section == 'allowed':
                allowed.setdefault(name, set()).update(numbers)
                ports.setdefault(name, row(name, 'trunk'))
            return []
        return None

    _, unknown = tables.scan(text, handle)
    for name, item in ports.items():
        if name in allowed and name in native:
            # native_vlan is the untagged VLAN actually carried, not a native
            # default excluded from the allowed list.
            item['native_vlan'] = native.get(name) if native.get(name) in allowed[name] else None
            item['tagged_vlans'] = sorted(allowed[name] - {native.get(name)})
    return list(ports.values()), unknown


def parse(profile, query, text):
    parsed = _cs().port_vlan__parse(profile, query, text)
    if parsed is not None:
        return parsed
    if profile in _ar().CAMPUS:
        return _ar().port_vlan_parse(query, text, campus_interfaces=campus_interfaces, trunks=trunks)
    if profile in _ju().port_vlan_BINDINGS:
        from . import tables
        return _ju().port_vlan_parse(profile, text, columns=tables.columns, port=tables.port, vlan=tables.vlan,
                                   scan=tables.scan, row=row)
    if (family := _family(profile)) is not None:
        from . import tables
        return family.exos(text, tables=tables, row=row)
    return [], []


def read(auth, read_query, interface=None):
    """Combine sources before filtering/paging; never enable an additional query."""
    from . import tables
    profile = auth.ssh_platform
    query = _bindings().get(profile)
    if query is None:
        return tables.parse(profile, 'port_vlan', None, '', status='unsupported')
    result = read_query(query, 'port_vlan') if query in auth.enabled_queries else tables.parse(
        profile, 'port_vlan', query, '', status='permission_denied')
    family = _family(profile)
    if family is not None:
        secondary, table = family.STATUS_QUERY, 'interface'
    else:
        secondary, table = _status_joins()[profile]
    joined = not secondary
    if secondary:
        if secondary in auth.enabled_queries:
            other = read_query(secondary, table)
            ports = {item['port']: item for item in result['records']}
            for item in other['records']:
                if family is not None:
                    family.join_status(ports, item)
                elif item['port'] in ports:
                    ports[item['port']]['oper_status'] = item['oper_status']
                else:
                    ports[item['port']] = item
            result['records'] = list(ports.values())
            combine(result, other)
            joined = other['status'] in ('ok', 'empty')
        else:
            result['warnings'].append('port_vlan_status_join_not_enabled')
            result['coverage']['complete'] = False
    _cs().port_vlan__read(auth, read_query, interface, result=result)
    result['coverage']['parsed_records'] = len(result['records'])
    result['coverage']['missing_fields'] = sorted(field for field in ('tagged_vlans', 'oper_status')
                                                 if any(item[field] is None for item in result['records']))
    if result['coverage']['missing_fields']:
        result['coverage']['complete'] = False
    else:
        result['warnings'] = [w for w in result['warnings'] if w != 'fields_absent_in_catalogue_output']
    if result['status'] == 'empty' and result['records']:
        result['status'] = 'ok'
    result['coverage']['complete'] = (joined and result['status'] in ('ok', 'empty') and not result['unparsed']
                                      and not result['coverage']['missing_fields']
                                      and 'refusal_like_line_in_data' not in result['warnings'])
    return result


def combine(result, other):
    result['sources'].extend(other['sources'])
    result['unparsed'].extend(other['unparsed'])
    result['warnings'] = list(dict.fromkeys(result['warnings'] + other['warnings']))
    result['coverage']['unparsed_lines'] = len(result['unparsed'])
    result['coverage']['complete'] &= other['coverage']['complete']
    if other['status'] not in ('ok', 'empty') and result['status'] in ('ok', 'empty'):
        result['status'], result['ok'] = other['status'], False


def join_vlans(auth, result, read_query):
    return _cs().port_vlan__join_vlans(auth, result, read_query)


def membership(item, vlan_id):
    if not item or vlan_id is None or item['tagged_vlans'] is None:
        return {'carries_vlan': None, 'tagging': 'missing'}
    if vlan_id in (item['access_vlan'], item['native_vlan']) or vlan_id in (item.get('untagged_vlans') or []):
        return {'carries_vlan': True, 'tagging': 'untagged'}
    if vlan_id in item['tagged_vlans']:
        return {'carries_vlan': True, 'tagging': 'tagged'}
    return {'carries_vlan': False, 'tagging': None}


def join_interfaces(auth, result, read_query):
    """EXOS tagging comes from VLAN membership, never from a count of VLANs."""
    if 'ports_description' in auth.enabled_queries:
        descriptions = read_query('ports_description', 'interface')
        named = {row['name']: row['description'] for row in descriptions['records']}
        for row in result['records']:
            if row['name'] in named:
                row['description'] = named[row['name']]
        # This auxiliary query intentionally supplies descriptions only.
        descriptions['coverage']['missing_fields'] = []
        descriptions['coverage']['complete'] = descriptions['status'] in ('ok', 'empty') and not descriptions['unparsed']
        descriptions['warnings'] = [w for w in descriptions['warnings'] if w != 'fields_absent_in_catalogue_output']
        combine(result, descriptions)
    else:
        result['warnings'].append('interface_description_join_not_enabled')
    if 'vlan_detail' not in auth.enabled_queries:
        for row in result['records']:
            row['trunk'] = None
        result['warnings'].append('interface_vlan_join_not_enabled')
        result['coverage']['complete'] = False
        return result
    membership = read_query('vlan_detail', 'port_vlan')
    members = {row['port']: row for row in membership['records']}
    for row in result['records']:
        item = members.get(row['name'])
        row['trunk'] = bool(item['tagged_vlans']) if item else None
        row['vlan_id'] = (item['native_vlan'] if item['mode'] == 'trunk' else item['access_vlan']) if item else None
    combine(result, membership)
    result['coverage']['parsed_records'] = len(result['records'])
    result['coverage']['missing_fields'] = [field for field in result['coverage']['missing_fields']
        if all(row.get(field) is None for row in result['records'])]
    result['coverage']['complete'] = (result['status'] in ('ok', 'empty') and not result['unparsed']
        and not result['coverage']['missing_fields'] and membership['coverage']['complete'])
    if not result['coverage']['missing_fields']:
        result['warnings'] = [w for w in result['warnings'] if w != 'fields_absent_in_catalogue_output']
    return result


def _moved(name):
    """The loader of a name whose code is in the plugin, for the modules that read it here."""
    return lambda: getattr(_cs(), "port_vlan__" + name)


__getattr__ = deferred.attributes(
    __name__, CAMPUS=_campus, BINDINGS=_bindings, _STATUS_JOINS=_status_joins,
    **{name: _moved(name) for name in ("IOS_VOICE_PROFILES", "SWITCHPORT", "access_switchport")})
