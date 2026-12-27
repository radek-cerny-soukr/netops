"""Linux iproute2 text adapters; catalogue queries and permissions stay authoritative.

Brief links have no MTU. Only the existing, inventory-bound interface_link query
supplies it. Route attributes outside the shared record schema are ignored.

The role passes its services: `tables` offers record and lines, `normalization` offers normalize_mac.
"""
from __future__ import annotations

import ipaddress
import json
import re
from functools import partial

from ..identity import system, tested_builds
from .read_policy_linux import SYSTEM_SUPPORT_KEYS

STATES = frozenset({'UP', 'DOWN', 'UNKNOWN', 'DORMANT', 'LOWERLAYERDOWN', 'NOTPRESENT', 'TESTING'})
NUD = frozenset({'INCOMPLETE', 'REACHABLE', 'STALE', 'DELAY', 'PROBE', 'FAILED', 'NOARP', 'PERMANENT', 'NONE'})
NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,63}')


def name(value):
    # ip prints the peer/master suffix on veth/VLAN links; it is not the name.
    value = value.split('@', 1)[0]
    if not NAME.fullmatch(value):
        raise ValueError('invalid Linux interface name')
    return value


def _state(value):
    if value not in STATES:
        raise ValueError('unknown Linux link state')
    return value.lower()


def _flags(value):
    if not re.fullmatch(r'<[A-Z0-9_,\-]+>', value):
        raise ValueError('invalid link flags')
    return 'up' if 'UP' in value[1:-1].split(',') else 'down'


def _link_address(value, *, normalization):
    """MAC of an Ethernet-like link; None for `link/none` and the IP address an IP tunnel prints.

    sit, ipip and gre devices, including the fallback `sit0@NONE ... 0.0.0.0 <NOARP>`, have no MAC.
    """
    if value == 'link/none':
        return None
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return normalization.normalize_mac(value)
    return None


def _brief_link(value, *, tables, normalization):
    parts = value.split()
    if len(parts) not in (3, 4):
        return None
    mac = _link_address(parts[2], normalization=normalization) if len(parts) == 4 else None
    return tables.record('interface', name=name(parts[0]), oper_status=_state(parts[1]),
                         mac=mac, admin_status=_flags(parts[-1]))


def addresses(table, text, *, tables):
    """ip -brief address: one row per printed IPv4/IPv6 address, including aliases."""
    def parse(value):
        parts = value.split()
        interface, state = name(parts[0]), _state(parts[1])
        rows = []
        index = 2
        while index < len(parts):
            if parts[index] == 'metric':
                if index + 1 >= len(parts) or not parts[index + 1].isdigit():
                    return None
                index += 2
                continue
            address = ipaddress.ip_interface(parts[index])
            index += 1
            if index < len(parts) and parts[index] == 'peer':
                peer = parts[index + 1]
                if '/' not in peer:
                    return None
                peer_address = ipaddress.ip_interface(peer)
                if peer_address.version != address.version:
                    return None
                # Point-to-point brief output prints the prefix on the peer.
                address = ipaddress.ip_interface(f'{address.ip}/{peer_address.network.prefixlen}')
                index += 2
            rows.append(tables.record('ip_interface', interface=interface, ip=str(address.ip),
                                      prefix_length=address.network.prefixlen, oper_status=state))
        return rows
    return tables.lines(text, parse)


ROUTE_VALUES = frozenset({'via', 'src', 'dev', 'metric', 'proto', 'scope'})
ROUTE_METADATA = frozenset({'nhid', 'mtu', 'advmss', 'table', 'pref', 'expires', 'realm', 'weight'})
ROUTE_FLAGS = frozenset({'linkdown', 'dead', 'onlink'})


def _via(parts, index):
    if parts[index] == 'inet6':
        return str(ipaddress.IPv6Address(parts[index + 1])), index + 2
    return str(ipaddress.IPv4Address(parts[index])), index + 1


def _route_record(prefix, route, *, tables, hop=None):
    """Keep the header attributes on every path, and each next hop's flags on that path only."""
    path = route if hop is None else hop
    row = tables.record('route', prefix=prefix, next_hop=path.get('via'), interface=path.get('dev'),
                        protocol=route.get('proto'))
    row.update(metric=route.get('metric'), linkdown='linkdown' in route or 'linkdown' in path,
               dead='dead' in route or 'dead' in path)
    if 'weight' in path:
        row['weight'] = path['weight']
    return row


def _route(value, multipath=False, *, tables):
    """One `ip route show` line. With `multipath`, a header whose next hops follow on `nexthop` lines."""
    parts = value.split()
    prefix = '0.0.0.0/0' if parts[0] == 'default' else str(ipaddress.IPv4Network(parts[0]))
    values, index = {}, 1
    while index < len(parts):
        key = parts[index]
        if key == 'nexthop':
            # A one-line multipath form is not the catalogue output.
            return None
        if key in ROUTE_FLAGS:
            values[key] = True
            index += 1
            continue
        if key in ROUTE_METADATA:
            item = parts[index + 1]
            index += 3 if key in ('mtu', 'advmss') and item == 'lock' else 2
            if index > len(parts):
                return None
            if key == 'nhid':
                if key in values or not re.fullmatch(r'[0-9]{1,10}', item):
                    return None
                values[key] = item
            continue
        if key not in ROUTE_VALUES:
            # An additional attribute may be a flag or have a value. Resume at
            # the next recognized field so a flag cannot swallow that field.
            index += 1
            continue
        item = parts[index + 1]
        if key in values:
            return None
        if key == 'via':
            values[key], index = _via(parts, index + 1)
            continue
        if key == 'src':
            item = str(ipaddress.IPv4Address(item))
        elif key == 'dev':
            item = name(item)
        elif key == 'metric':
            if not re.fullmatch(r'[0-9]+', item):
                return None
            item = int(item)
        elif key in ('proto', 'scope'):
            if not re.fullmatch(r'[A-Za-z0-9_-]+', item):
                return None
        values[key] = item
        index += 2
    if multipath:
        return None if {'via', 'dev'} & values.keys() else (prefix, values)
    if 'via' not in values and 'dev' not in values:
        # The ID alone does not describe a next hop, including for nexthop groups;
        # a header without a next hop is only complete with its `nexthop` lines.
        return None
    return _route_record(prefix, values, tables=tables)


NEXTHOP_FLAGS = ROUTE_FLAGS | {'pervasive'}


def _nexthop(value):
    """`nexthop via <address> dev <name> weight <n>` of a multipath route; None for another shape."""
    parts = value.split()
    if parts[:1] != ['nexthop']:
        return None
    values, index = {}, 1
    while index < len(parts):
        key = parts[index]
        if key in NEXTHOP_FLAGS:
            values[key] = True
            index += 1
            continue
        if key not in ('via', 'dev', 'weight') or key in values or index + 1 >= len(parts):
            return None
        item = parts[index + 1]
        if key == 'via':
            values[key], index = _via(parts, index + 1)
            continue
        if key == 'dev':
            item = name(item)
        elif not re.fullmatch(r'[0-9]{1,10}', item) or int(item) == 0:
            return None
        else:
            item = int(item)
        values[key] = item
        index += 2
    return values if 'dev' in values else None


def routes(text, *, tables):
    """`ip route show`: a multipath route is one record per next hop, all with the same prefix.

    The kernel prints such a route as a header without `via`/`dev` and one indented `nexthop` line
    per path. A header without any `nexthop` line, or a `nexthop` line without a header, is unparsed.
    """
    rows, unknown = [], []
    pending = None  # (line number, raw header, prefix, route attributes, next hops)
    partial = False

    def close():
        if pending is None:
            return
        number, raw, prefix, route, hops = pending
        if not hops or partial:
            unknown.append({'line': number, 'text': raw})
        for hop in hops:
            rows.append(_route_record(prefix, route, tables=tables, hop=hop))

    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value or re.fullmatch(r'[-=+ ]+', value):
            continue
        if value.split(maxsplit=1)[0] == 'nexthop':
            try:
                hop = _nexthop(value) if pending is not None and raw[:1].isspace() else None
            except (ValueError, IndexError):
                hop = None
            if hop is None:
                unknown.append({'line': number, 'text': raw})
                partial = pending is not None
            else:
                pending[-1].append(hop)
            continue
        close()
        pending, partial = None, False
        try:
            record = _route(value, tables=tables)
            if record is not None:
                rows.append(record)
                continue
            header = _route(value, multipath=True, tables=tables)
        except (ValueError, IndexError):
            header = None
        if header is None:
            unknown.append({'line': number, 'text': raw})
        else:
            pending = (number, raw, *header, [])
    close()
    return rows, sorted(unknown, key=lambda item: item['line'])


def _neighbor(value, *, tables, normalization):
    parts = value.split()
    address = str(ipaddress.ip_address(parts[0]))
    values, index, state = {}, 1, None
    while index < len(parts):
        key = parts[index]
        if key in NUD:
            if state is not None:
                return None
            state = key.lower()
            index += 1
        elif key in ('router', 'proxy', 'extern_learn', 'managed', 'use'):
            index += 1
        elif key in ('dev', 'lladdr') and key not in values:
            values[key] = (name(parts[index + 1]) if key == 'dev'
                           else normalization.normalize_mac(parts[index + 1]))
            index += 2
        else:
            return None
    if 'dev' not in values:
        return None
    return tables.record('neighbor_l3', ip=address, mac=values.get('lladdr'),
                         interface=values['dev'], type=state)


def _fdb(value, *, tables, normalization):
    parts = value.split()
    mac = normalization.normalize_mac(parts[0])
    values, index, kind = {}, 1, None
    while index < len(parts):
        key = parts[index]
        if key in ('permanent', 'static', 'dynamic', 'stale'):
            selected = 'static' if key in ('permanent', 'static') else 'dynamic'
            if kind is not None and kind != selected:
                return None
            kind = selected
            index += 1
        elif key in ('self', 'offload', 'extern_learn', 'sticky', 'router'):
            index += 1
        elif key == 'dst' and key not in values:
            # VXLAN remote endpoint of the entry; the entry itself stays on its device.
            values[key] = str(ipaddress.ip_address(parts[index + 1]))
            index += 2
        elif key in ('dev', 'master', 'vlan') and key not in values:
            item = parts[index + 1]
            if key == 'vlan':
                if not item.isdigit() or not 1 <= int(item) <= 4094:
                    return None
                item = int(item)
            else:
                item = name(item)
            values[key] = item
            index += 2
        else:
            return None
    if 'dev' not in values:
        return None
    # iproute2 prints no state word for a learned (NUD_REACHABLE) entry and "stale" for an
    # aged learned one; both are dynamic. permanent/static (NUD_PERMANENT/NUD_NOARP) are static.
    row = tables.record('mac_entry', mac=mac, port=values['dev'], vlan_id=values.get('vlan'),
                        type=kind or 'dynamic')
    if 'dst' in values:
        row['remote_endpoint'] = values['dst']
    return row


# Explicitly recognized ip -details metadata (not exposed by the shared schema).
LINK_META = frozenset('qdisc state mode group qlen master promiscuity allmulti minmtu maxmtu '
                     'link-netnsid addrgenmode numtxqueues numrxqueues gso_max_size gso_max_segs tso_max_size '
                     'tso_max_segs gro_max_size gso_ipv4_max_size gro_ipv4_max_size parentbus parentdev brd permaddr'.split())
BRIDGE_META = frozenset('forward_delay hello_time max_age ageing_time stp_state priority vlan_filtering '
                       'vlan_protocol bridge_id designated_root root_port root_path_cost topology_change '
                       'topology_change_detected hello_timer tcn_timer topology_change_timer gc_timer '
                       'vlan_default_pvid vlan_stats_enabled vlan_stats_per_port group_fwd_mask group_address '
                       'mcast_snooping no_linklocal_learn mcast_vlan_snooping mcast_router mcast_query_use_ifaddr '
                       'mcast_querier mcast_hash_elasticity mcast_hash_max mcast_last_member_count '
                       'mcast_startup_query_count mcast_last_member_interval mcast_membership_interval '
                       'mcast_querier_interval mcast_query_interval mcast_query_response_interval '
                       'mcast_startup_query_interval mcast_stats_enabled mcast_igmp_version mcast_mld_version '
                       'nf_call_iptables nf_call_ip6tables nf_call_arptables fdb_n_learned fdb_max_learned mst_enabled'.split())

BRIDGE_SLAVE_META = frozenset('state priority cost hairpin guard root_block fastleave learning flood '
                              'port_id port_no designated_port designated_cost designated_bridge designated_root '
                              'hold_timer message_age_timer forward_delay_timer topology_change_ack config_pending '
                              'proxy_arp proxy_arp_wifi mcast_router mcast_fast_leave mcast_flood bcast_flood '
                              'mcast_to_unicast neigh_suppress neigh_vlan_suppress vlan_tunnel isolated locked mab '
                              'group_fwd_mask group_fwd_mask_str backup_port backup_nhid'.split())


def _vlan_metadata(parts):
    if (len(parts) < 4 or parts[0] != 'protocol' or parts[1] not in ('802.1Q', '802.1ad')
            or parts[2] != 'id' or not parts[3].isdigit() or not 1 <= int(parts[3]) <= 4094):
        return False
    remaining = parts[4:]
    if remaining and remaining[0].startswith('<'):
        if not re.fullmatch(r'<(?:REORDER_HDR|GVRP|LOOSE_BINDING|MVRP|BRIDGE_BINDING)(?:,(?:REORDER_HDR|GVRP|LOOSE_BINDING|MVRP|BRIDGE_BINDING))*>', remaining[0]):
            return False
        remaining = remaining[1:]
    return _metadata(remaining, LINK_META)


def _metadata(parts, allowed):
    return len(parts) % 2 == 0 and all(parts[index] in allowed for index in range(0, len(parts), 2))


def detail(table, text, *, tables, normalization):
    rows, unknown = [], []
    current = master = None
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value:
            continue
        recognized = False
        try:
            header = re.fullmatch(r'\d+: (\S+): (<[^>]+>) mtu (\d+)(?: (.*))?', value)
            if header:
                current = master = None
                meta = (header[4] or '').split()
                if _metadata(meta, LINK_META):
                    fields = dict(zip(meta[::2], meta[1::2]))
                    master = fields.get('master')
                    current = tables.record('interface', name=name(header[1]), admin_status=_flags(header[2]),
                                            oper_status=_state(fields['state']) if 'state' in fields else None,
                                            mtu=int(header[3]))
                    rows.append(current)
                    recognized = True
            elif current is not None:
                parts = value.split()
                if parts[0] in ('link/ether', 'link/loopback') and _metadata(parts[2:], LINK_META):
                    current['mac'] = normalization.normalize_mac(parts[1])
                    recognized = True
                elif parts[0] == 'link/none' and _metadata(parts[1:], LINK_META):
                    recognized = True
                elif parts[0] == 'altname' and len(parts) == 2:
                    name(parts[1])
                    recognized = True
                elif parts[0] == 'bridge' and _metadata(parts[1:], BRIDGE_META | LINK_META):
                    recognized = True
                elif parts[0] == 'bridge_slave' and _metadata(parts[1:], BRIDGE_SLAVE_META | LINK_META):
                    recognized = True
                elif parts[0] == 'vlan' and _vlan_metadata(parts[1:]):
                    recognized = True
                elif parts[0] == 'dummy' and _metadata(parts[1:], LINK_META):
                    # A dummy link prints its kind; a bond member prints it alone before `bond_slave`.
                    recognized = True
                elif parts[0] == 'bond' and _bond_detail(current, parts[1:]):
                    recognized = True
                elif parts[0] == 'bond_slave' and _bond_slave_detail(current, master, parts[1:]):
                    recognized = True
        except (ValueError, IndexError):
            pass
        if not recognized:
            unknown.append({'line': number, 'text': raw})
    return rows, unknown


BOND_MODE = re.compile(r'[a-z0-9][a-z0-9.-]{0,31}')
BOND_SLAVE_STATES = frozenset({'ACTIVE', 'BACKUP'})
MII_STATUS = frozenset({'UP', 'GOING_DOWN', 'DOWN', 'GOING_BACK'})
# `-d` text detail of a bond and of a bond member (iproute2 ip/iplink_bond.c). The adapter reads the mode,
# member state and MII status; other printed bond options are recognized metadata.
BOND_META = frozenset('mode active_slave miimon updelay downdelay peer_notify_delay use_carrier arp_interval '
                      'arp_missed_max arp_validate arp_all_targets arp_ip_target ns_ip6_target primary '
                      'primary_reselect fail_over_mac xmit_hash_policy resend_igmp num_grat_arp all_slaves_active '
                      'min_links lp_interval packets_per_slave lacp_active lacp_rate coupled_control ad_select '
                      'ad_actor_sys_prio ad_user_port_key ad_actor_system tlb_dynamic_lb ad_aggregator ad_num_ports '
                      'ad_actor_key ad_partner_key ad_partner_mac'.split())
BOND_SLAVE_META = frozenset('state mii_status link_failure_count perm_hwaddr queue_id prio ad_aggregator_id '
                            'ad_actor_oper_port_state ad_actor_oper_port_state_str ad_partner_oper_port_state '
                            'ad_partner_oper_port_state_str'.split())


def _bond_metadata(parts, allowed):
    """`key value` pairs of a bond line; arp_ip_target/ns_ip6_target print one comma-separated value."""
    values, index = {}, 0
    while index < len(parts):
        key = parts[index]
        if key not in allowed or index + 1 >= len(parts) or key in values:
            return None
        values[key] = parts[index + 1]
        index += 2
    return values


def _bond_detail(current, parts):
    """`bond mode ...` line of `ip -details link show`; the members are not printed on the bond."""
    values = _bond_metadata(parts, BOND_META | LINK_META)
    if values is None or not BOND_MODE.fullmatch(values.get('mode', '')):
        return False
    current.update(kind='bond', bond_mode=values['mode'])
    return True


def _bond_slave_detail(current, master, parts):
    """`bond_slave state ACTIVE mii_status UP ...` line of a bond member; its bond is the `master` header value."""
    values = _bond_metadata(parts, BOND_SLAVE_META | LINK_META)
    if (values is None or values.get('state') not in BOND_SLAVE_STATES
            or values.get('mii_status') not in MII_STATUS or master is None):
        return False
    current.update(master=name(master), member_state=values['state'].lower(),
                   member_mii_status=values['mii_status'].lower())
    return True


LINK_JSON = 'overview_link_statistics'


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate key in link JSON')
    return result


def _json_link_error(index, reason):
    return {'line': 1, 'text': f'ip -j link object {index}: {reason}'}


def _json_link(row, *, tables, normalization):
    """One `ip -j -d link` object as an interface record; ValueError for an unsupported shape."""
    if not isinstance(row, dict):
        raise ValueError('not an object')
    record = tables.record('interface', name=name(row['ifname']))
    flags, state, mtu = row.get('flags'), row.get('operstate'), row.get('mtu')
    if not (isinstance(flags, list) and all(isinstance(flag, str) and re.fullmatch(r'[A-Z0-9_-]+', flag)
                                            for flag in flags)):
        raise ValueError('invalid flags')
    if not isinstance(state, str):
        raise ValueError('invalid operstate')
    if type(mtu) is not int or mtu < 0:
        raise ValueError('invalid mtu')
    record.update(admin_status='up' if 'UP' in flags else 'down', oper_status=_state(state), mtu=mtu)
    link_type, address = row.get('link_type'), row.get('address')
    if link_type in ('ether', 'loopback') and isinstance(address, str):
        record['mac'] = normalization.normalize_mac(address)
    elif not isinstance(link_type, str):
        raise ValueError('invalid link_type')
    linkinfo = row.get('linkinfo')
    if linkinfo is not None and not isinstance(linkinfo, dict):
        raise ValueError('invalid linkinfo')
    linkinfo = linkinfo or {}
    if linkinfo.get('info_kind') == 'bond':
        info_data = linkinfo.get('info_data')
        if info_data is not None and not isinstance(info_data, dict):
            raise ValueError('invalid bond info_data')
        mode = (info_data or {}).get('mode')
        if not isinstance(mode, str) or not BOND_MODE.fullmatch(mode):
            raise ValueError('bond without a mode')
        record.update(kind='bond', bond_mode=mode, members=[])
    if linkinfo.get('info_slave_kind') == 'bond':
        data, master = linkinfo.get('info_slave_data'), row.get('master')
        if not isinstance(master, str) or not isinstance(data, dict):
            raise ValueError('bond member without its bond')
        member_state, mii = data.get('state'), data.get('mii_status')
        if member_state not in BOND_SLAVE_STATES or mii not in MII_STATUS:
            raise ValueError('bond member without a known state')
        record.update(master=name(master), member_state=member_state.lower(), member_mii_status=mii.lower())
    return record


def link_json(table, text, *, tables, normalization):
    """`ip -s -d -j link show`: one interface record per link object.

    Bonds add kind, bond_mode and members (names of the links whose master is the bond); bond
    members add master, member_state and member_mii_status. Other links keep the shared fields.
    A malformed object, a duplicate name, or a member naming an absent bond is unparsed and the
    other objects remain.
    """
    try:
        objects = json.loads(text, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        return [], [{'line': 1, 'text': 'ip -j link output is not one JSON array'}]
    if not isinstance(objects, list):
        return [], [{'line': 1, 'text': 'ip -j link output is not one JSON array'}]
    rows, unknown = [], []
    for index, item in enumerate(objects, 1):
        try:
            rows.append((index, _json_link(item, tables=tables, normalization=normalization)))
        except (KeyError, TypeError, ValueError) as exc:
            unknown.append(_json_link_error(index, str(exc) if isinstance(exc, ValueError) else 'missing field'))
    counts = {}
    for _, row in rows:
        counts[row['name']] = counts.get(row['name'], 0) + 1
    duplicates = {key for key, count in counts.items() if count > 1}
    kept = []
    for index, row in rows:
        if row['name'] in duplicates:
            unknown.append(_json_link_error(index, 'duplicate interface name'))
        else:
            kept.append((index, row))
    bonds = {row['name']: row for _, row in kept if row.get('kind') == 'bond'}
    result = []
    for index, row in kept:
        if 'member_state' in row:
            bond = bonds.get(row['master'])
            if bond is None:
                unknown.append(_json_link_error(index, 'bond member of an absent bond'))
                continue
            bond['members'].append(row['name'])
        result.append(row)
    for bond in bonds.values():
        bond['members'].sort()
    return result, sorted(unknown, key=lambda item: item['text'])


def parse(table, text, *, tables, normalization):
    if table == 'ip_interface':
        return addresses(table, text, tables=tables)
    if table in ('route', 'route_all'):
        return routes(text, tables=tables)
    parser = {'interface': _brief_link,
              'neighbor_l3': _neighbor, 'mac_entry': _fdb}.get(table)
    if parser is None:
        return [], []
    return tables.lines(text, partial(parser, tables=tables, normalization=normalization))


SYSTEM_SUPPORT = re.compile("".join(
    r"netops:%s\n(?P<%s>.*?)\nnetops:%s:(?P<%s_rc>[0-9]{1,3})\n" % ((key,) * 4) for key in SYSTEM_SUPPORT_KEYS), re.S)


def system_support(table, text, *, tables):
    """`system_support`: the system, its network manager and the Admin operations with live evidence on both.

    Every marker must stand exactly once and in order; another shape gives no row. The final line feed of an answer
    that the second marker added is not part of it. The manager read is converted to its states before it is used.
    """
    found = SYSTEM_SUPPORT.fullmatch(text if text.endswith("\n") else text + "\n")
    if found is None or len(re.findall(r"(?m)^netops:", text)) != 2 * len(SYSTEM_SUPPORT_KEYS):
        return [], [{'line': 1, 'text': 'system support answer does not have the expected parts'}]
    answers = {key: (int(found[key + "_rc"]), found[key]) for key in SYSTEM_SUPPORT_KEYS}
    unknown = []
    try:
        manager = system.manager(system.manager_states(*answers.pop("manager")))
    except ValueError:
        manager = None
        unknown.append({'line': text.count("\n", 0, found.start("manager")), 'text': 'network manager read failed'})
    host = system.identify(answers)
    operations = tested_builds.ADMIN.get((host.build, manager), ())
    support = 'unknown' if host.name is None or manager is None else 'tested' if operations else 'untested'
    return [tables.record(table, system=host.name, version=host.version, major=host.major, base=host.base,
                          build=host.build, network_manager=manager, problem=host.problem, admin_support=support,
                          tested_operations=sorted(operations))], unknown


def register(tables, *, normalization):
    """Add the Linux bindings and parsers to the role's table registries; the parsers keep the role's services."""
    services = dict(tables=tables, normalization=normalization)
    tables.BINDINGS['linux'] = {'interface': 'links', 'ip_interface': 'addresses', 'route': 'routes',
                                'route_all': 'routes', 'neighbor_l3': 'neighbors', 'neighbor_l3_v6': 'neighbors',
                                'mac_entry': 'bridge_fdb', 'system_support': 'system_support'}
    tables.PARSERS['linux'] = partial(parse, **services)
    tables.QUERY_PARSERS[('linux', 'interface', 'interface_link')] = partial(detail, **services)
    tables.QUERY_PARSERS[('linux', 'interface', LINK_JSON)] = partial(link_json, **services)
    tables.QUERY_PARSERS[('linux', 'system_support', 'system_support')] = partial(system_support, tables=tables)
