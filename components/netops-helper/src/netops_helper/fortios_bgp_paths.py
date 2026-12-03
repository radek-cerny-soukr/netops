"""FortiOS per-prefix BGP RIB paths and best-path evidence."""
from ipaddress import ip_address, ip_network
import re


QUERIES = frozenset({'bgp_prefix_paths', 'ipv6_bgp_prefix_paths'})
_HEADER = re.compile(r'(?:VRF ([0-9]+) )?BGP routing table entry for (\S+)')
_COUNT = re.compile(r'Paths: \(([0-9]+) available, (?:best #([0-9]+)|no best path), table [A-Za-z0-9_.-]+'
                    r'(?:, graceful shutdown)?\)')
_PEER = re.compile(r'([^\s()]+)(?: ?\(([0-9A-Fa-f:]+)\))?(?: \(metric [0-9]+\))? from (\S+) \(([0-9.]+)\)')
_AS_PATH = re.compile(r'(?:Local|[0-9]+(?:[ .{},()0-9]*[0-9)}])?)')
_ORIGIN = re.compile(r'Origin (?:IGP|EGP|incomplete)\b[^,]*(?:, [A-Za-z_0-9 -]+)*')
_ADVERTISED = re.compile(r'[0-9A-Fa-f]*[.:][0-9A-Fa-f:.]+(?: +[0-9A-Fa-f]*[.:][0-9A-Fa-f:.]+)*')


def _entry(lines, prefix):
    head = _HEADER.fullmatch(lines[0])
    network = ip_network(head[2])
    count = _COUNT.fullmatch(lines[1]) if len(lines) > 1 else None
    result = {'vrf': int(head[1]) if head[1] else None, 'prefix': str(network), 'paths': [],
              'available': int(count[1]) if count else None, 'complete': False, 'best_path': None}
    same_prefix = ip_network(prefix) == network if '/' in prefix else ip_address(prefix) in network
    if not count or not same_prefix:
        return result
    best = int(count[2]) if count[2] else None
    pending_path = path = None
    unparsed = False
    advertised = False
    for line in lines[2:]:
        if line == 'Advertised to non peer-group peers:':
            advertised = True
        elif line == 'Not advertised to any peer' or re.fullmatch(r'Original VRF [0-9]+', line):
            advertised = False
        elif advertised and _ADVERTISED.fullmatch(line):
            continue
        elif peer := _PEER.fullmatch(line):
            advertised = False
            if pending_path is None or path is not None:
                unparsed = True
                continue
            hop, source, router_id = map(ip_address, (peer[1], peer[3], peer[4]))
            link_local = ip_address(peer[2]) if peer[2] else None
            if link_local and (network.version != 6 or link_local.version != 6 or not link_local.is_link_local):
                unparsed = True
                continue
            if hop.version != network.version or router_id.version != 4:
                unparsed = True
                continue
            path = {'next_hop': str(hop), 'peer': str(source), 'router_id': str(router_id),
                    'as_path': pending_path}
            if link_local:
                path['link_local_next_hop'] = str(link_local)
            pending_path = None
        elif path is not None and _ORIGIN.fullmatch(line):
            path['best'] = 'best' in (part.strip() for part in line.split(',')[1:])
            result['paths'].append(path)
            path = None
        elif line == '[REDACTED]' or re.fullmatch(
                r'(?:Last update|Community|Extended Community|Advertised Path ID|Received Path ID): .+', line):
            if not result['paths'] or path is not None or pending_path is not None:
                unparsed = True
        elif _AS_PATH.fullmatch(line):
            if pending_path is not None or path is not None:
                unparsed = True
            advertised = False
            pending_path = line
        else:
            unparsed = True
    best_rows = [index for index, row in enumerate(result['paths'], 1) if row['best']]
    if (not unparsed and path is None and pending_path is None and len(result['paths']) == result['available']
            and best_rows == ([best] if best is not None else [])):
        result.update(complete=True, best_path=best)
    else:
        for row in result['paths']:
            row['best'] = None
    return result


def summarize(output, prefix):
    prefix = str(ip_network(prefix)) if '/' in prefix else str(ip_address(prefix))
    if output.strip() == '% Network not in table':
        return {'status': 'empty', 'complete': True, 'entries': []}
    blocks, records = [], []
    unparsed = False
    for line in map(str.strip, output.splitlines()):
        if not line:
            continue
        if _HEADER.fullmatch(line):
            blocks.append([])
        if blocks:
            blocks[-1].append(line)
        else:
            unparsed = True
    for block in blocks:
        try:
            records.append(_entry(block, prefix))
        except ValueError:
            unparsed = True
    complete = not unparsed and all(record['complete'] for record in records)
    if len({(record['vrf'], record['prefix']) for record in records}) != len(records):
        complete = False
    if not complete:
        for record in records:
            record.update(complete=False, best_path=None)
            for path in record['paths']:
                path['best'] = None
    return {'status': 'unparsed' if not complete else 'ok' if records else 'empty',
            'complete': complete, 'entries': records}
