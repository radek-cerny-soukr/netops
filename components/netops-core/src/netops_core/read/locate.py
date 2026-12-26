"""Cross-platform hostname evidence and LLDP peer classification."""
import re

from .policy import normalize_platform

# FortiAP system names ("FortiAP-231K", "FAP-221E"); the LLDP tables carry no system description.
AP_NAME = re.compile(r'(?:fortiap|fap)(?![a-z])', re.IGNORECASE)


def profile_of(target):
    """The catalogue name of the platform of an enrolled target, None without one."""
    platform = target.ssh_platform
    return None if platform is None else normalize_platform(platform)


def resolve_name(evidence, leases):
    """Add unnamed leases linked by the original evidence, without transitive expansion."""
    evidence = list(evidence)
    ips = {row['ip'] for row in evidence if row.get('ip')}
    macs = {row['mac'] for row in evidence if row.get('mac')}
    # A DNS answer or device inventory can name the address of a lease with no hostname.
    for lease in leases:
        if lease in evidence or not (lease['ip'] in ips or lease['mac'] in macs):
            continue
        evidence.append(lease)
    ips.update(row['ip'] for row in evidence if row.get('ip'))
    macs.update(row['mac'] for row in evidence if row.get('mac'))
    if len(ips) > 1 or len(macs) > 1:
        return evidence, None, 'conflicting_address_bindings'
    if not any(row['table'] == 'dhcp_lease' for row in evidence):
        return evidence, None, 'matching_lease_not_observed'
    return evidence, (next(iter(ips)), next(iter(macs))), None


def verify_lease(evidence, mac):
    observed = {row['mac'] for row in evidence if row['table'] == 'neighbor_l3'}
    if observed - {mac}:
        return 'lease_arp_mismatch'
    if not observed:
        return 'matching_arp_not_observed'
    return None


def peer_kind(neighbor, aliases, hosts=frozenset(), *, addresses, tables):
    """What an LLDP neighbour is, from its advertised capabilities and the enrolled targets.

    switch: an enrolled target (alias or management address) or a bridge/router;
    phone / ap: telephone (T) or WLAN AP (W) without router (R): clients sit behind it;
    a WLAN AP that is also a station (FortiAP advertises B,W,R,S) or is named FortiAP/FAP is an ap too;
    unknown: a neighbour that advertises no capabilities cannot be classified;
    endpoint: anything else (station only, other).
    """
    if neighbor.get('neighbor') in aliases or any(address in hosts for address in addresses):
        return 'switch'
    codes = set((tables.capabilities(neighbor.get('capabilities')) or '').split(','))
    codes.discard('')
    if AP_NAME.match(neighbor.get('neighbor') or '') or 'W' in codes and ('R' not in codes or 'S' in codes):
        return 'ap'
    if not codes:
        return 'unknown'
    if 'R' not in codes and 'T' in codes:
        return 'phone'
    if codes & {'B', 'R'}:
        return 'switch'
    return 'endpoint'
