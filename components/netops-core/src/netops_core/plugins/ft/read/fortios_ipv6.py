"""FortiOS IPv6 interface addresses from the kernel address listing, and the IPv6 routing table."""
import ipaddress
import re

from .fortios_routes import fortios_table  # noqa: F401  (the whole IPv6 table, `get router info6 routing-table`)


_ADDRESS = re.compile(
    r'dev=[0-9]{1,10}\s+devname=(?P<interface>[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,63})'
    r'\s+flag=[A-Z-]{1,16}\s+scope=[0-9]{1,3}\s+prefix=(?P<prefix>[0-9]{1,3})'
    r'\s+addr=(?P<ip>[0-9A-Fa-f:.]+)\s+preferred=[0-9]{1,10}\s+valid=[0-9]{1,10}'
    r'\s+cstamp=[0-9]{1,10}\s+tstamp=[0-9]{1,10}'
)


def addresses(table, text, *, tables):
    """Bind the shared record and lines helpers at table registration."""

    def row(value):
        match = _ADDRESS.fullmatch(value)
        if match is None:
            return None
        ip = ipaddress.IPv6Interface(match['ip'] + '/' + match['prefix'])
        return tables.record(table, interface=match['interface'], ip=str(ip.ip),
                             prefix_length=ip.network.prefixlen, address_family='ipv6')

    return tables.lines(text, row)
