"""Junos table declarations, parsers and request rules for the Helper."""

from __future__ import annotations

import ipaddress
import re
from functools import partial

from netops_core.read.normalization import source_record
from netops_core.read.query import Query
from netops_core.read.table_cells import columns, cut, matches
from netops_core.read.tables import MAC, vlan

from .query_catalog.junos import ELS_QUERIES as JUNIPER_JUNOS_ELS_QUERIES
from .query_catalog.junos import JUNOS_QUERIES as JUNIPER_JUNOS_QUERIES

READ_QUERIES = {
    "juniper_junos": JUNIPER_JUNOS_QUERIES,
    "juniper_junos_els": JUNIPER_JUNOS_ELS_QUERIES,
}
STYLE = 'junos'

CANDIDATES = {
    "juniper_junos": {
        "non_els_srx_mac": Query("show ethernet-switching table | no-more", {}, "Non-ELS EX/SRX MAC table.", visibility="opaque"),
        "non_els_mx_mac": Query("show bridge mac-table | no-more", {}, "MX bridge MAC table.", visibility="opaque"),
        "non_els_srx_vlans": Query("show vlans | no-more", {}, "Non-ELS EX/SRX VLAN list.", visibility="opaque"),
        "non_els_mx_vlans": Query("show bridge domain extensive | no-more", {}, "MX bridge domain list.", visibility="opaque"),
        "non_els_stp_ports": Query("show spanning-tree interface | no-more", {}, "Non-ELS STP interfaces.", visibility="opaque"),
    },
}


def switch_sources(profile, add):
    if profile == "juniper_junos_els":
        add("vlans", required=False, optional_query=True)


def address_family_served(ask):
    profile, table, family = ask.profile, ask.table, ask.address_family
    both = family in ('ipv4', 'ipv6')
    return profile.startswith('juniper_junos') and table in ('ospf_neighbor', 'bgp_peer') and both


def routing_query(ask, query, filters):
    profile, table, family = ask.profile, ask.table, ask.address_family
    if family and profile.startswith('juniper_junos'):
        if table == 'ospf_neighbor' and family == 'ipv6':
            query = 'ospfv3_neighbors'
        if table == 'bgp_peer':
            filters['address_family'] = family
        return (query,)
    return None


def query_override(private_bindings, ask, filters):
    profile, table = ask.profile, ask.table
    if profile == 'juniper_junos' and (profile, table) in private_bindings:
        matches = [name for name in private_bindings[profile, table] if name in (ask.enabled_queries or ())]
        query = matches[0] if len(matches) == 1 else None
        if query == 'non_els_srx_mac' and 'vlan_id' in filters:
            # The documented source prints VLAN names only.
            raise ValueError('vlan_id filter does not apply to this source: the Junos non-ELS SRX/EX MAC table reports VLAN names, not ids')
        return (query,)
    return None


def bind_envelope(envelope):
    """Security reads need the Helper's capture clock even before table registration."""
    global response_envelope
    response_envelope = envelope


def bind_parsers(*, scan_rows, make_record, port_name, mac_address, ports, capability_codes, bgp_states,
                 bgp_state_names, is_ipv6, parse_neighbor, parse_arp, parse_ospf, parse_lldp, envelope):
    """Bind shared table functions and constants, never a session or the role module."""
    global scan, record, port, normalize_mac, port_list, CAPABILITY_CODES, BGP_STATES, BGP_STATE_NAMES
    global ipv6_table, _neighbor_line, _arp_rows, _ospf_neighbors, _lldp_summary
    scan, record, port, normalize_mac, port_list = scan_rows, make_record, port_name, mac_address, ports
    CAPABILITY_CODES, BGP_STATES, BGP_STATE_NAMES = capability_codes, bgp_states, bgp_state_names
    ipv6_table, _neighbor_line, _arp_rows = is_ipv6, parse_neighbor, parse_arp
    _ospf_neighbors, _lldp_summary = parse_ospf, parse_lldp
    bind_envelope(envelope)


def neighbor_line(parts, address):
    return parts[3] if ':' not in address else parts[-1]


JUNOS_IFL = re.compile(r'(?:(?:[a-z]{2}-\d+/\d+/\d+(?::\d+)?|ae\d+|reth\d+|lag\d+|irb|vtep\S*|esi\.\d+)(?:\.\d+)?|\.local\.\.\d+)')


def mac_junos(text):
    def handle(raw, value):
        if matches(value, (r'MAC flags \(.*', r'[A-Z]{1,2} - .*', r'Ethernet switching table\s*:\s*\d+ entries.*', r'Routing instance\s*:\s*\S+',
                           r'Vlan\s+MAC\s+MAC\s+Logical\s+Active', r'name\s+address\s+flags\s+interface\s+source',
                           r'Vlan\s+MAC\s+MAC\s+Logical', r'name\s+address\s+flags\s+interface', r'MAC database for switching instance.*',
                           r'Vlan\s+MAC\s+MAC\s+Age\s+GBP\s+Logical\s+NH\s+MAC\s+RTR', r'name\s+address\s+flags\s+Tag\s+interface\s+Index\s+property\s+ID',
                           r'VLAN\s+MAC address\s+Type.*', r'\s*(?:\w+ )?entries?.*')):
            return []
        if value.startswith('(') or re.match(r'\s+\S+, ', raw) and ' - ' in value or re.match(r'\s+[A-Z]{1,4} - .*\)?$', raw):
            return []           # wrapped legend of the MAC flags
        m = re.fullmatch(r'(\S+)\s+(' + MAC + r'|\*)\s+(\S+)\s+(.*)', value)
        if not m:
            return None
        if m[2] == '*':
            return []           # flood entry
        flags = m[3].upper()
        # The logical interface is the first token that is an interface name: later releases insert Age and GBP Tag columns
        # (a dash or a number) before it and NH Index, MAC property and RTR ID after it.
        cell = next((token for token in m[4].split() if JUNOS_IFL.fullmatch(token)), None)
        if cell is None:
            return None
        # ELS prints the VLAN by name; the tag comes from a join with `show vlans`, never from a guess.
        return record('mac_entry', mac=normalize_mac(m[2]), vlan_id=vlan(m[1]), vlan_name=m[1], port=port(cell),
                      type='dynamic' if flags.startswith('D') else 'static' if flags.startswith(('S', 'P')) else None)
    return scan(text, handle)


def arp_rows(value):
    m = re.fullmatch(r'(' + MAC + r')\s+(\S+)\s+(\S+)(?:\s+\[\S+\])?(?:\s+[a-z][a-z-]*)+', value)       # flags: none, permanent published, ...
    fields = (m[2], m[1], m[3]) if m else None
    return fields


def lldp_summary(raw, value, starts):
    if re.match(r'Local Interface\s+Parent Interface\s+Chassis Id\s+Port info\s+System Name', value):
        starts[:] = columns(raw, 'Parent Interface', 'Chassis Id', 'Port info', 'System Name')
        return []
    if not starts:
        return None
    name, remote_port = cut(raw, starts, 3), cut(raw, starts, 2)
    return name, remote_port


def ospf_neighbors(value):
    if matches(value, (r'Address\s+(?:Intf|Interface)\s+State\s+ID\s+Pri\s+Dead',)):
        return []
    m = re.fullmatch(r'(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(Down|Attempt|Init|2Way|ExStart|Exchange|Loading|Full)\s+(\d+\.\d+\.\d+\.\d+)\s+\d+\s+\d+', value)
    vrf = None
    fields = (m[4], m[3].upper(), m[1], m[2]) if m else None
    return m, vrf, fields


def ospf_details(row):
    row['address_family'] = 'ipv4'
    return row


def route_junos(text, *, include_next_hop_type=False):
    """`show route A detail`: only active entries, like the whole-table parser."""
    state = {'prefix': None, 'protocol': None, 'vrf': None, 'hops': [], 'active': False, 'hop_type': None}
    out = []

    def close_entry():
        if state['prefix'] is None or state['protocol'] is None or not state['active']:
            return
        for hop, interface, selected in state['hops'] or [(None, None, None)]:
            row = record('route', prefix=state['prefix'], next_hop=hop, interface=interface,
                         protocol=state['protocol'], vrf=state['vrf'], preference=state['preference'],
                         metric=state['metric'], best=state['active'], selected=selected)
            if include_next_hop_type and state['hop_type'] is not None:
                row['next_hop_type'] = state['hop_type']
            out.append(row)

    def close():
        close_entry()
        state.update(prefix=None, protocol=None, hops=[], active=False, hop_type=None)

    def handle(raw, value):
        m = re.fullmatch(r'(?:(\S+)\.)?inet6?\.\d+: \d+ destinations, \d+ routes \(.*\)', value)
        if m:
            close()
            state['vrf'] = m[1] or 'default'
            return []
        m = re.fullmatch(r'([0-9a-fA-F:.]+/\d+) \(\d+ entr(?:y|ies), \d+ announced\)', value)
        if m:
            close()
            state['prefix'] = str(ipaddress.ip_network(m[1], strict=False))
            return []
        if state['prefix'] is None:
            return [] if value in ('inet.0:', 'inet6.0:') or value.startswith('Limit/Threshold: ') else None
        m = re.match(r'([*@]?)\s*(\w[\w-]*)\s+Preference: (\d+)', value)
        if m:
            close_entry()
            state.update(protocol=JUNOS_ROUTE_PROTOCOL.get(m[2].lower(), m[2].lower()),
                         preference=int(m[3]), metric=None, active=m[1] == '*', hops=[], hop_type=None)
            return []
        m = re.fullmatch(r'State: <([^>]*)>', value)
        if m:
            state['active'] = 'Active' in m[1].split()
            return []
        m = re.fullmatch(r'Next hop type: ([A-Za-z][A-Za-z -]*?)(?:, Next hop index: \d+)?', value)
        if m:
            state['hop_type'] = m[1]
            return []
        m = re.fullmatch(r'Next hop:[ \t]+(?:([0-9a-fA-F:.]+)[ \t]+)?via[ \t]+(\S+?)(, selected)?', value)
        if m:
            state['hops'].append((str(ipaddress.ip_address(m[1])) if m[1] else None, port(m[2]), bool(m[3])))
            return []
        if value.startswith(('Next hop:', 'Next hop type:')):
            return None
        if raw[:1].isspace():
            # The metric can follow all the next hops, on the same line as Age.
            metric = re.search(r'(?:^|\s)Metric:\s+(\d+)(?=,|\s|$)', value)
            if metric:
                state['metric'] = int(metric[1])
            return []           # the attribute lines of a route entry (Age, State, AS path ...)
        return None
    rows, unknown = scan(text, handle)
    close()
    return out, unknown



JUNOS_ROUTE_PROTOCOL = {'static': 'static', 'direct': 'connected', 'local': 'local', 'ospf': 'ospf', 'ospf3': 'ospf', 'bgp': 'bgp', 'is-is': 'isis',
                        'rip': 'rip', 'ripng': 'rip', 'access': 'access', 'access-internal': 'access', 'aggregate': 'aggregate', 'inet6': 'local',
                        'igmp': 'igmp', 'pim': 'pim', 'evpn': 'evpn', 'l2circuit': 'l2circuit', 'ldp': 'ldp', 'rsvp': 'rsvp', 'multicast': 'multicast'}


def route_junos_table(text):
    """`show route`: a block per routing table ("inet.0: N destinations ..."), a prefix line with the protocol entries
    (`*[OSPF/10] age, metric N`, `[BGP/170] ...`) and the next hops (`> to A via ifl`, `via ifl`, `Local via ifl`) below it.
    One record per next hop of the active entry (marked `+` or `*`), or one record for the entry when it has no next hop."""
    state = {'vrf': None, 'prefix': None, 'entries': [], 'continued': False}
    out = []

    def close():
        if state['prefix'] is None:
            return
        entries = state['entries']
        active = next((e for e in entries if e['active']), None)
        if active is not None:
            for hop, interface, selected in active['hops'] or [(None, None, None)]:
                out.append(record('route', prefix=state['prefix'], next_hop=hop, interface=interface,
                                  protocol=active['protocol'], vrf=state['vrf'], preference=active['preference'],
                                  metric=active['metric'], best=active['active'], selected=selected))
        state.update(prefix=None, entries=[])

    def entry(marker, name, preference, rest):
        protocol = JUNOS_ROUTE_PROTOCOL.get(name.lower())
        if protocol is None:
            raise ValueError
        if not re.fullmatch(r'(?:(?:\d+w)?(?:\d+d)? ?\d{1,2}:\d{2}:\d{2}|(?:\d+[wdhms])+|\d+)(?:,.*)?', rest.strip()) and rest.strip():
            raise ValueError
        metric = re.search(r',\s*metric\s+(\d+)(?=,|\s|$)', rest)
        state['entries'].append({'active': marker in ('+', '*'), 'protocol': protocol, 'hops': [],
                                 'preference': int(preference), 'metric': int(metric[1]) if metric else None})

    def handle(raw, value):
        m = re.fullmatch(r'(?:(\S+)\.)?(?:inet6?|mpls|iso|inet6color|inetcolor|bgp\.[a-z0-9.]+)\.?\d*: \d+ destinations?, \d+ routes? \(.*\)', value)
        if m:
            close()
            state['vrf'] = m[1] or 'default'
            return []
        if matches(value, (r'Limit/Threshold: .*', r'\+ = Active Route, - = Last Active, \* = Both', r'Restart Complete', r'[a-z0-9._-]+: \d+ destinations?, .*')):
            return []
        m = re.fullmatch(r'([0-9a-fA-F:.]+(?:/\d+)?)(?:\s+([*+-]?)\[([A-Za-z0-9-]+)/(\d+)\]\s*(.*))?', value)
        if m and not raw[:1].isspace():
            close()
            prefix = m[1] if '/' in m[1] else m[1] + ('/128' if ':' in m[1] else '/32')
            state['prefix'] = str(ipaddress.ip_network(prefix, strict=False))
            if m[3]:
                entry(m[2], m[3], m[4], m[5])
            return []
        if state['prefix'] is None:
            return None
        m = re.fullmatch(r'([*+-]?)\[([A-Za-z0-9-]+)/(\d+)\]\s*(.*)', value)
        if m:
            entry(*m.groups())
            return []
        if not state['entries']:
            return None
        m = re.fullmatch(r'>?\s*to\s+([0-9a-fA-F:.]+)(?:%\S+)?\s+via\s+(\S+?)(?:\s+(?:weight|Push|Pop|Swap)\b.*|,.*)?', value)
        if m:
            state['entries'][-1]['hops'].append((str(ipaddress.ip_address(m[1])), port(m[2]), value.startswith('>')))
            return []
        m = re.fullmatch(r'>?\s*(?:Local\s+)?via\s+(\S+?)(?:\s+(?:weight|Push|Pop|Swap)\b.*|,.*)?', value)
        if m:
            state['entries'][-1]['hops'].append((None, port(m[1]), value.startswith('>')))
            return []
        if matches(value, (r'MultiRecv', r'Discard', r'Reject', r'Receive', r'Multicast', r'Indirect', r'AS path:.*', r'Aggregate', r'>?\s*to table \S+')):
            return []
        return None
    rows, unknown = scan(text, handle)
    close()
    return out, unknown



JUNOS_CAPABILITY_WORDS = {'other': 'O', 'repeater': 'P', 'bridge': 'B', 'wlan-access-point': 'W', 'router': 'R', 'telephone': 'T',
                          'docsis-cable-device': 'C', 'station-only': 'S'}


def junos_capabilities(value):
    words = [word.lower() for word in value.split()]
    if not words:
        return None
    found = {JUNOS_CAPABILITY_WORDS.get(word, 'O') for word in words}
    return ','.join(code for code, _ in CAPABILITY_CODES if code in found)


def junos_lldp_detail(text):
    """`show lldp neighbors detail`: a "Local Information:" block and a "Neighbor Information:" block per neighbor, then
    "Organization Info" blocks (Index/OUI/Subtype/Info). System Description is free text and not parsed."""
    rows, unknown = [], []
    current, section = None, None
    known = {'local interface', 'parent interface', 'local port id', 'ageout count', 'chassis id', 'chassis type', 'port type', 'port id',
             'port description', 'system name', 'system description', 'address', 'address type', 'interface number', 'interface subtype',
             'oid', 'index', 'oui', 'subtype', 'info', 'supported', 'enabled'}
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value:
            continue
        if value in ('LLDP Neighbor Information:', 'LLDP Neighbour Information:'):
            continue
        if value == 'Local Information:':
            current = record('lldp_neighbor')
            rows.append(current)
            section = 'local'
            continue
        if current is None:
            unknown.append({'line': number, 'text': raw})
            continue
        if value in ('Neighbor Information:', 'Neighbour Information:'):
            section = 'neighbor'
            continue
        if value == 'System capabilities':
            section = 'capabilities'
            continue
        if value == 'Management address':
            section = 'management'
            continue
        if value == 'Organization Info':
            section = 'organization'
            continue
        m = re.match(r'Index: \d+ Time to live: \d+ Time mark: .* Age: \d+ secs\s*$', value)
        if m:
            continue
        label, separator, argument = value.partition(':')
        label = label.rstrip()
        key = label.lower() if separator and re.fullmatch(r'[A-Za-z][A-Za-z0-9 /().-]*', label) else None
        if section == 'description' and key not in known:
            continue                    # the System Description is free text and may wrap over several lines
        if key is None or not (key in known or key.startswith('med ')):
            unknown.append({'line': number, 'text': raw})
            continue
        argument = argument.strip()
        if key == 'system description':
            section = 'description'
            continue
        if section == 'description':
            section = 'neighbor'
        try:
            if key == 'local interface':
                current['local_port'] = port(argument)
            elif key == 'port id' and section == 'neighbor':
                current['neighbor_port'] = argument
            elif key == 'system name' and section == 'neighbor':
                current['neighbor'] = argument or None
            elif key == 'enabled' and section == 'capabilities':
                current['capabilities'] = junos_capabilities(argument)
            elif key == 'address' and section == 'management' and current['management_ip'] is None:
                current['management_ip'] = str(ipaddress.ip_address(argument))
        except ValueError:
            unknown.append({'line': number, 'text': raw})
    return rows, unknown



def junos_bgp_peers(text):
    """`show bgp summary`: counters, a table block, then `Peer AS InPkt OutPkt OutQ Flaps Last Up/Dwn State` rows;
    an established peer lists `table: active/received/accepted/damped` lines below it, and a peer that is not
    established prints its state (Active, Idle, Connect ...). Older layouts print the counters in the State column."""
    state = {'peer': None, 'table_name': False}
    content = [(number, line) for number, line in enumerate(text.splitlines(), 1) if line.strip()]
    if content and all(line.strip().startswith('Warning: License key missing') for _, line in content):
        # The warning states nothing about the peers.
        return [], [{'line': number, 'text': line} for number, line in content]

    def handle(raw, value):
        if matches(value, (r'Threading mode: .*', r'Default eBGP mode: .*', r'Groups: \d+ Peers: \d+ Down peers: \d+',
                           r'Table\s+Tot Paths\s+Act Paths\s+Suppressed\s+History\s+Damp State\s+Pending',
                           r'Peer\s+AS\s+InPkt\s+OutPkt\s+OutQ\s+Flaps\s+Last Up/Dwn\s+State\|.*',
                           r'Warning: License key missing.*', r'BGP is not running', r'[0-9]+(?:\s+[0-9]+){5}',
                           r'\d+/\d+/\d+(?:/\d+)?', r'[a-z0-9._-]+\.(?:inet6?|l3vpn|l2vpn|evpn|mvpn|iso|isovpn)\.\d+\s*', r'[a-z0-9._-]+\.\d+\s*')):
            return []
        if re.fullmatch(r'[a-z0-9._-]+\.\d+(?:\s+\d+){6}', value):
            return []                       # a table row: name and six counters
        m = re.fullmatch(r'([0-9a-fA-F:.]+)(?:%\S+)?\s+(\d+(?:\.\d+)?)\s+\d+\s+\d+\s+\d+\s+\d+\s+\S+\s+(\S+)', value)
        if m and not raw[:1].isspace():
            address = str(ipaddress.ip_address(m[1]))
            word = m[3]
            counts = re.fullmatch(r'(\d+)/(\d+)/(\d+)(?:/(\d+))?', word)
            if counts:
                established, prefixes = 'Established', int(counts[2])
            elif word.lower() in ('establ', 'established'):
                established, prefixes = 'Established', None
            elif word.lower() in BGP_STATES:
                established, prefixes = BGP_STATE_NAMES[word.lower()], None
            else:
                return None
            state['peer'] = record('bgp_peer', neighbor=address, remote_as=m[2], state=established, prefixes=prefixes, vrf='default')
            state['peer']['address_family'] = 'ipv6' if ':' in address else 'ipv4'
            return state['peer']
        m = re.fullmatch(r'([a-z0-9._-]+\.(?:inet6?|l3vpn|l2vpn|evpn|mvpn|iso|isovpn)\.\d+|[a-z0-9._-]+\.\d+): (\d+)/(\d+)/(\d+)(?:/(\d+))?', value)
        if m and state['peer'] is not None and raw[:1].isspace():
            if state['peer']['prefixes'] is None:
                state['peer']['prefixes'] = int(m[3])
            return []
        return None
    return scan(text, handle)


JUNOS_MUX = {'collecting distributing': 'bundled', 'detached': 'down', 'waiting': 'waiting', 'attached': 'standalone'}


def junos_lacp(text):
    """`show lacp interfaces`: an "Aggregated interface:" block per bundle with actor/partner rows and the mux state per member."""
    state = {'lag': None, 'section': None}

    def member(name):
        lag = state['lag']
        found = next((item for item in lag['members'] if item['port'] == name), None)
        if found is None:
            found = {'port': name, 'state': 'unknown'}
            lag['members'].append(found)
        return found

    def handle(raw, value):
        m = re.fullmatch(r'Aggregated interface: (\S+)', value)
        if m:
            state.update(lag=record('lag', name=port(m[1]), protocol='LACP', status=None, members=[]), section=None)
            return state['lag']
        if state['lag'] is None:
            return None
        if re.fullmatch(r'LACP state:\s+Role\s+Exp\s+Def\s+Dist\s+Col\s+Syn\s+Aggr\s+Timeout\s+Activity', value, re.I):
            state['section'] = 'state'
            return []
        if re.fullmatch(r'LACP protocol:\s+Receive State\s+Transmit State\s+Mux State', value, re.I):
            state['section'] = 'protocol'
            return []
        if state['section'] == 'state':
            m = re.fullmatch(r'(\S+?)(?:\s+\(FUP\))?\s+(Actor|Partner)\s+(Yes|No)\s+(Yes|No)\s+(Yes|No)\s+(Yes|No)\s+(Yes|No)\s+(Yes|No)\s+(Fast|Slow)\s+(Active|Passive)', value)
            if m:
                item = member(port(m[1]))
                if m[2] == 'Actor' and item['state'] == 'unknown':
                    item['state'] = 'bundled' if m[5] == 'Yes' and m[6] == 'Yes' else 'down'
                return []
        elif state['section'] == 'protocol':
            fields = value.split()
            name = fields.pop(0) if fields else None
            if fields[:1] == ['(FUP)']:
                fields.pop(0)
            # Receive is one token, transmit may contain multiple words; mux is
            # a fixed suffix. Split once so malformed whitespace cannot backtrack.
            mux = ' '.join(fields[-2:]) if fields[-2:] == ['Collecting', 'distributing'] else (fields[-1] if fields else '')
            mux_width = 2 if mux == 'Collecting distributing' else 1
            if len(fields) >= 2 + mux_width and mux in ('Collecting distributing', 'Detached', 'Waiting', 'Attached'):
                member(port(name))['state'] = JUNOS_MUX[mux.lower()]
                return []
        return None
    rows, unknown = scan(text, handle)
    for lag in rows:
        lag['status'] = 'up' if any(item['state'] == 'bundled' for item in lag['members']) else 'down'
    return rows, unknown


JUNOS_STP_ROLE = {'root': 'root', 'desg': 'designated', 'altn': 'alternate', 'alt': 'alternate', 'back': 'backup', 'bkup': 'backup', 'mstr': 'master',
                  'dis': 'disabled', 'bdrg': 'boundary'}
JUNOS_STP_STATE = {'fwd': 'forwarding', 'blk': 'blocking', 'lrn': 'learning', 'lis': 'listening', 'dis': 'disabled', 'dsc': 'discarding', 'bkn': 'broken'}


def junos_stp(text):
    """ELS `show spanning-tree interface`: "Spanning tree interface parameters for instance N", then one row per port."""
    state = {'instance': None}

    def handle(raw, value):
        m = re.fullmatch(r'Spanning tree interface parameters for instance (\d+)', value)
        if m:
            state['instance'] = int(m[1])
            return []
        if re.fullmatch(r'Spanning-tree is not enabled at global level\.', value):
            return []
        if matches(value, (r'Interface\s+Port ID\s+Designated\s+Designated\s+Port\s+State\s+Role', r'port ID\s+bridge ID\s+Cost')):
            return []
        m = re.fullmatch(r'(\S+)\s+\d+:\d+\s+\d+:\d+\s+\d+\.[0-9a-fA-F]+\s+(\d+)\s+(\S+)\s+(\S+)', value)
        if m and state['instance'] is not None:
            role, status = JUNOS_STP_ROLE.get(m[4].lower()), JUNOS_STP_STATE.get(m[3].lower())
            if role is None or status is None:
                return None
            return record('stp_port', instance=str(state['instance']), port=port(m[1]), role=role, state=status, cost=int(m[2]))
        return None
    return scan(text, handle)


def register_non_els(register_private_table, *, port_list, port, record, scan, normalize_mac):
    from . import junos_non_els

    junos_non_els.register(register_private_table, junos_stp, port_list=port_list, port=port, record=record,
                           scan=scan, normalize_mac=normalize_mac)


JUNOS_NAME = r'[A-Za-z][A-Za-z0-9]*(?:[-/][0-9]+)*(?:[./:][0-9]+)*'


def junos_interfaces(text):
    """`show interfaces terse`: every row has Admin and Link; address-family lines continue the row above."""
    def handle(raw, value):
        if re.match(r'Interface\s+Admin\s+Link\s+Proto\s+Local\s+Remote', value):
            return []
        if raw[:1].isspace() and (re.fullmatch(r'(?:inet6?|iso|mpls|eth-switch|tnp|multiservice|vpls|ccc|bridge|aenet)\s*.*', value)
                                  or re.fullmatch(r'[0-9a-fA-Fx:.]+(?:/\d+)?(?:\s*-->\s*\S+)?', value)):
            return []           # address-family lines continue the interface row above
        m = re.fullmatch(r'(' + JUNOS_NAME + r')\s+(up|down)\s+(up|down)(?:\s+(.*))?', value)
        if not m:
            return None
        return record('interface', name=m[1], admin_status=m[2], oper_status=m[3])
    return scan(text, handle)


def junos_vlans(text):
    state = {'last': None}

    def handle(raw, value):
        if re.match(r'Routing instance\s+VLAN name\s+Tag\s+Interfaces', value):
            return []
        m = re.fullmatch(r'(\S+)\s+(\S+)\s+(\d+|NA)\s*(.*)', value)
        if m and not raw[:1].isspace():
            result = record('vlan', name=m[2], vlan_id=int(m[3]) if m[3].isdigit() else None, ports=port_list(m[4]))
            state['last'] = result
            return result
        if state['last'] is not None and raw[:1].isspace() and re.fullmatch(r'[\w/.:*, -]+', value):
            state['last']['ports'].extend(port_list(value))
            return []
        return None
    return scan(text, handle)


def junos_neighbors(text):
    """IPv4 `show arp no-resolve` or IPv6 `show ipv6 neighbors`, told apart by their headers."""
    if ipv6_table(text):
        return scan(text, lambda raw, value: [] if value.startswith(('IPv6 Address', 'Total entries')) else _neighbor_line(value, 'junos'))
    return _arp_rows(text, 'junos')


def junos(table, text):
    if table == 'ospf_neighbor':
        return _ospf_neighbors(text, 'junos')
    if table == 'bgp_peer':
        return junos_bgp_peers(text)
    if table == 'lag':
        return junos_lacp(text)
    if table == 'stp_port':
        return junos_stp(text)
    if table == 'route':
        return route_junos(text) if re.search(r'\(\d+ entr(?:y|ies), \d+ announced\)', text) else route_junos_table(text)
    if table == 'lldp_neighbor':
        return junos_lldp_detail(text) if 'Local Information:' in text else _lldp_summary(text, 'junos')
    if table == 'interface':
        return junos_interfaces(text)
    if table == 'vlan':
        return junos_vlans(text)
    if table == 'mac_entry':
        return mac_junos(text)
    return junos_neighbors(text)


def register_tables(BINDINGS, PARSERS):
    for _profile in ('juniper_junos', 'juniper_junos_els'):
        BINDINGS[_profile] = {k: v for k, v in BINDINGS['cisco_ios'].items()
                              if k not in ('stp_port', 'lag') and (_profile.endswith('_els') or k not in ('vlan', 'mac_entry'))}
        BINDINGS[_profile].update(lldp_neighbor='lldp_neighbors_detail', route_all='route_table', lag='lacp_interfaces')
        if _profile.endswith('_els'):
            BINDINGS[_profile]['stp_port'] = 'stp_interfaces'
        PARSERS[_profile] = junos


def register_ip_ospf(BINDINGS, QUERY_PARSERS, parsers, *, record, name):
    from .hport import junos_ospfv3

    ospfv3 = partial(junos_ospfv3, record=record, name=name)
    for _profile in ('juniper_junos', 'juniper_junos_els'):
        BINDINGS[_profile]['ip_interface_v6'] = 'interfaces'
        QUERY_PARSERS[(_profile, 'ip_interface_v6', 'interfaces')] = parsers[_profile]
        for _query in ('ospfv3_neighbors', 'ospfv3_neighbors_interface'):
            QUERY_PARSERS[(_profile, 'ospf_neighbor', _query)] = ospfv3


_JUNOS_FILTER_NAME = r"[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,63}"
_JUNOS_BINDING_LINE = re.compile(
    rf"(?m)^[ \t]*(inactive:[ \t]+)?(input|output)(?:-list)?[ \t]+"
    rf"(\[[ \t\n]*{_JUNOS_FILTER_NAME}(?:[ \t\n]+{_JUNOS_FILTER_NAME})*[ \t\n]*\]|{_JUNOS_FILTER_NAME});[ \t]*$"
)


def junos_firewall_bindings(text):
    """Accept only the IPv4 filter leaf output from the reviewed configuration command."""
    rows = []
    for match in _JUNOS_BINDING_LINE.finditer(text):
        inactive, direction, names = match.groups()
        rows.extend({"filter": name, "direction": direction, "inactive": bool(inactive)}
                    for name in names.strip("[] ").split())
    complete = not _JUNOS_BINDING_LINE.sub("", text).strip()
    return {"records": rows, "complete": complete}


def junos_firewall_counters(text):
    filters = []
    current, section = None, None
    complete = True
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        match = re.fullmatch(rf"Filter:\s*({_JUNOS_FILTER_NAME})", line)
        if match:
            current = {"filter": match[1], "counters": [], "policers": []}
            filters.append(current)
            section = None
        elif current is not None and line in {"Counters:", "Policers:"}:
            section = line[:-1].lower()
        elif section and re.fullmatch(r"Name\s+(?:Bytes\s+)?Packets", line):
            continue
        else:
            counter = re.fullmatch(r"(\S+)\s+(?:(\d+)\s+)?(\d+)", line)
            if not (section and counter and (section == "policers" or counter[2] is not None)):
                complete = False
                continue
            current[section].append({"name": counter[1], "bytes": int(counter[2]) if counter[2] else None,
                                     "packets": int(counter[3])})
    return {"records": filters, "complete": complete and bool(filters)}


def junos_cluster_status(text):
    cluster = re.search(r"(?m)^Cluster ID:\s*(\d+)", text)
    groups = list(re.finditer(r"(?m)^Redundancy group:\s*(\d+)\s*,\s*Failover count:\s*(\d+)", text))
    rows = []
    for index, group in enumerate(groups):
        end = groups[index + 1].start() if index + 1 < len(groups) else len(text)
        nodes = re.findall(r"(node\d+)\s+(\d+)\s+(\S+)\s+(yes|no)\s+(yes|no)\s+(.+?)(?=\s+node\d+\s+|$)",
                           text[group.end():end], re.M)
        rows.append({"group": int(group[1]), "failovers": int(group[2]), "nodes": [
            {"node": node, "priority": int(priority), "status": status, "preempt": preempt == "yes",
             "manual": manual == "yes", "monitor_failures": [] if failures.strip() == "None" else failures.split()}
            for node, priority, status, preempt, manual, failures in nodes
        ]})
    return {"cluster_id": int(cluster[1]) if cluster else None, "records": rows,
            "complete": bool(cluster and rows) and all(len({node["node"] for node in row["nodes"]}) == 2 for row in rows)}


def junos_cluster_interfaces(text):
    links = {}
    rows = []
    section = None
    headings = {"Control interfaces:": "control", "Fabric interfaces:": "fabric",
                "Redundant-ethernet Information:": "reth", "Redundant-pseudo-interface Information:": "pseudo"}
    complete = True
    for raw in text.splitlines():
        line = raw.strip()
        status = re.fullmatch(r"(Control|Fabric) link status:\s*(.+)", line)
        if status:
            links[status[1].lower()] = status[2]
        elif line in headings:
            section = headings[line]
        elif not line or line.startswith(("Index ", "Name ", "(Physical/Monitored)")):
            continue
        elif section == "control" and (match := re.fullmatch(r"\d+\s+(\S+)\s+(Up|Down|Admin Down)(?:\s+.*)?", line, re.I)):
            rows.append({"kind": section, "interface": match[1], "status": match[2]})
        elif section == "fabric" and (match := re.fullmatch(r"(fab\d+)(?:\s+(\S+)\s+(\w+)\s*/\s*(\w+)(?:\s+\S+)?)?", line)):
            rows.append({"kind": section, "interface": match[1], "child": match[2],
                         "physical_status": match[3], "monitored_status": match[4]})
        elif section in {"reth", "pseudo"} and (match := re.fullmatch(r"(\S+)\s+(Up|Down)\s+(\d+|Not configured)", line, re.I)):
            rows.append({"kind": section, "interface": match[1], "status": match[2],
                         "group": int(match[3]) if match[3].isdecimal() else None})
        else:
            complete = False
    return {"records": rows, "links": links, "complete": complete and bool(rows) and links.keys() == {"control", "fabric"}}


def junos_cluster_statistics(text):
    rows = []
    section = None
    services = False
    for raw in text.splitlines():
        line = raw.strip()
        link = re.fullmatch(r"(Control link|Child link)\s+(\d+):?", line)
        if link:
            services = False
            section = {"kind": link[1].lower(), "index": int(link[2]), "counters": {}}
            rows.append(section)
        elif line == "Services Synchronized:":
            services = True
            section = None
        elif section and (counter := re.fullmatch(r"([\w ]+):\s*(\d+)", line)):
            field = counter[1].replace("Heartbeat packets errors", "Heartbeat packet errors")
            section["counters"][field] = int(counter[2])
        elif services:
            fields = line.rsplit(maxsplit=2)
            if len(fields) == 3 and all(value.isascii() and value.isdecimal() for value in fields[1:]):
                name, sent, received = fields
                rows.append({"kind": "service", "name": name, "sent": int(sent), "received": int(received)})
    required = {"control link": {"Heartbeat packets sent", "Heartbeat packets received", "Heartbeat packet errors"},
                "child link": {"Probes sent", "Probes received"}}
    complete = {row["kind"] for row in rows} >= required.keys() | {"service"} and all(
        required.get(row["kind"], set()) <= row.get("counters", {}).keys() for row in rows)
    return {"records": rows, "complete": complete}


def junos_firewall_diagnostics(profile, query, text, status, parameters, *, count_verified=True):
    from . import hdiag as triage_flow
    from .query_catalog.junos import FILTER_BINDING_QUERY

    if profile not in {"juniper_junos", "juniper_junos_els"} or status not in {"ok", "empty"}:
        return {}
    parsers = {
        "firewall_filters": junos_firewall_counters,
        "firewall_filter": junos_firewall_counters,
        FILTER_BINDING_QUERY: junos_firewall_bindings,
        "security_policies": triage_flow.srx_policies,
        "security_match_policies": triage_flow.srx_policies,
        "security_policy_hits": triage_flow.srx_policy_hits,
        "security_flow_sessions": triage_flow.srx_sessions,
        "security_source_nat_rules": triage_flow.srx_nat_rules,
        "security_destination_nat_rules": triage_flow.srx_nat_rules,
        "chassis_cluster_status": junos_cluster_status,
        "chassis_cluster_interfaces": junos_cluster_interfaces,
        "chassis_cluster_statistics": junos_cluster_statistics,
        "ike_security_associations": srx_ike_associations,
        "ipsec_security_associations": srx_ipsec_associations,
        "ipsec_statistics": srx_ipsec_statistics,
    }
    if query not in parsers:
        return {}
    if status == "empty":
        parsed = {"records": [], "complete": query == FILTER_BINDING_QUERY}
    else:
        parsed = parsers[query](text)
    if query == "security_policies":
        parsed["complete"] = parsed["complete"] and count_verified
    if query == FILTER_BINDING_QUERY:
        parsed["interface"] = parameters["interface"]
    if query == "firewall_filter" and parsed["records"]:
        parsed["complete"] = parsed["complete"] and [row["filter"] for row in parsed["records"]] == [parameters["filter"]]
    state = status if parsed["complete"] else "unparsed"
    envelope = response_envelope(profile, state, [source_record(query, text, state)],
                                 warnings=[] if parsed["complete"] else ["incomplete_output"],
                                 identity_coverage=False)
    envelope["coverage"]["complete"] = parsed["complete"]
    return {"diagnostics": parsed, "normalized": envelope}


def srx_ike_associations(text):
    rows = []
    headings = False
    unknown = False
    for raw in text.splitlines():
        cols = raw.split()
        if not cols:
            continue
        if cols[0] == "Index" and {"State", "Remote", "Mode"} <= set(cols):
            headings = True
            continue
        if len(cols) != 6 or not cols[0].isdecimal():
            unknown = True
            continue
        index, *values = cols
        if values[0] in {"UP", "DOWN"}:
            state, _, _, mode, peer = values
        else:
            peer, state, _, _, mode = values
        if state not in {"UP", "DOWN"}:
            unknown = True
            continue
        rows.append({"id": int(index), "remote_gateway": peer, "state": state.lower(), "mode": mode})
    return {"records": rows, "complete": headings and bool(rows) and not unknown}


_SRX_IPSEC_SA = re.compile(r"(?mi)^[ \t]*ID:\s*(\d+)\s+Virtual-system:\s*([^,]+),\s*VPN Name:\s*([^\n]+)")
_SRX_IPSEC_WING = re.compile(r"(?mi)^[ \t]*Direction:\s*(inbound|outbound),\s*SPI:\s*([0-9a-fx]+)")


def srx_ipsec_associations(text):
    rows = []
    headers = list(_SRX_IPSEC_SA.finditer(text))
    for index, header in enumerate(headers):
        end = headers[index + 1].start() if index + 1 < len(headers) else len(text)
        block = text[header.end():end]
        gateway = re.search(r"Local Gateway:\s*(\S+),\s*Remote Gateway:\s*(\S+)", block)
        bind = re.search(r"Bind-interface:\s*([^,\s]+)", block)
        wings = list(_SRX_IPSEC_WING.finditer(block))
        associations = []
        for number, wing in enumerate(wings):
            wing_end = wings[number + 1].start() if number + 1 < len(wings) else len(block)
            state = re.search(r"\bState:[ \t]*([^,\n]+)", block[wing.end():wing_end])
            associations.append({"direction": wing[1].lower(), "spi": wing[2], "state": state[1].strip() if state else None})
        rows.append({"id": int(header[1]), "virtual_system": header[2].strip(), "name": header[3].strip(),
                     "local_gateway": gateway[1] if gateway else None, "remote_gateway": gateway[2] if gateway else None,
                     "interface": bind[1] if bind else None, "associations": associations})
    complete = bool(rows) and len(rows) == len(re.findall(r"(?mi)^[ \t]*ID:", text)) and all(
        row["remote_gateway"] and {"inbound", "outbound"} == {
            sa["direction"] for sa in row["associations"] if sa["state"]
        } for row in rows
    )
    return {"records": rows, "complete": complete}


def srx_ipsec_statistics(text):
    rows = []
    scope = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if re.fullmatch(r"node\d+:", line):
            scope = {"node": line[:-1]}
            current = None
        elif line.startswith("Virtual-system:"):
            scope = {**scope, "virtual_system": line.partition(":")[2].strip()}
            current = None
        elif line in {"ESP Statistics:", "AH Statistics:", "Errors:"}:
            current = {"section": line[:-1], "counters": {}, **scope}
            rows.append(current)
        elif current is not None:
            for field in line.split(","):
                name, separator, value = field.partition(":")
                tokens = value.split(maxsplit=1)
                if separator and tokens and tokens[0].isascii() and tokens[0].isdecimal():
                    current["counters"][name.strip()] = int(tokens[0])
    esp = {"Encrypted bytes", "Decrypted bytes", "Encrypted packets", "Decrypted packets"}
    errors = {"ESP authentication failures", "ESP decryption failures", "Replay errors"}
    complete = any(row["section"] == "ESP Statistics" for row in rows) and any(row["section"] == "Errors" for row in rows) and all(
        (esp if row["section"] == "ESP Statistics" else errors if row["section"] == "Errors" else set()) <= row["counters"].keys()
        for row in rows
    )
    return {"records": rows, "complete": complete}
