"""IPv4 interface records, route joins and canonical IPv6 prefixes."""
import ipaddress

from .tables import vlan

TABLE = 'ip_interface'


def address(row, ip, vrf=None, *, tables):
    """A record for one IPv4 address; `ip` is "A.B.C.D" (no mask printed), "A.B.C.D/len" or "A.B.C.D mask"."""

    length = None
    if ' ' in ip or '/' in ip:
        found = ipaddress.IPv4Interface(ip.replace(' ', '/'))
        ip, length = str(found.ip), found.network.prefixlen
    interface = row['interface']
    # vlan() also accepts bare numbers, which are not SVI names.
    tag = vlan(interface)
    return tables.record(TABLE, interface=interface, ip=str(ipaddress.IPv4Address(ip)), prefix_length=length,
                         vlan_id=None if interface.isdecimal() else tag,
                         admin_status=row['admin_status'], oper_status=row['oper_status'], vrf=vrf)


def masks(rows, routes):
    """Prefix length of an address from the connected route of its interface that contains it."""
    for row in rows:
        if row['prefix_length'] is not None:
            continue
        ip = ipaddress.IPv4Address(row['ip'])
        lengths = {network.prefixlen for route in routes if route['protocol'] == 'connected' and route['interface'] == row['interface']
                   for network in (ipaddress.ip_network(route['prefix']),) if network.version == 4 and ip in network}
        if len(lengths) == 1:
            row['prefix_length'] = lengths.pop()


def gateways(rows, routes):
    """Join an unambiguous IPv4 default gateway via the same interface."""
    for row in rows:
        if ipaddress.ip_address(row['ip']).version != 4:
            continue
        choices = {route['next_hop'] for route in routes
                   if route['prefix'] == '0.0.0.0/0' and route['interface'] == row['interface']
                   and route['next_hop'] is not None}
        if len(choices) == 1:
            gateway = choices.pop()
            if ipaddress.ip_address(gateway).version == 4:
                row['gateway'] = gateway


def canonical_ipv6_prefix(value):
    # Strict IPv6 network in its canonical form; IPv4 and IPv4-mapped/mixed notation are refused.
    if '.' in value:
        raise ValueError('not an IPv6 prefix')
    network = ipaddress.IPv6Network(value, strict=True)
    if str(network) != value.lower():
        raise ValueError('not a canonical IPv6 prefix')
    return str(network)
