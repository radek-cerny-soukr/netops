"""The steps of the endpoint location that only Ruckus Unleashed has.

The Helper asks for a step or a property by its name at a fixed point and hands over what the step needs of the role:
`engine` (its names are read at each use) or a function."""

from __future__ import annotations

from netops_core.read.locate import profile_of

# An enrolled Unleashed controller is itself an access point.
CONTROLLER_IS_AP = True


def ruckus_reader(target):
    return profile_of(target) == 'ruckus_unleashed' and {'clients', 'access_points'} <= set(target.enabled_queries)


def endpoint_target(target):
    return ruckus_reader(target)


def controller_sources(auths, reader, bind):
    return [bind(a, reader, ap_options=ap_options) for a in auths if reader is not None and ruckus_reader(a)]


def ap_options(found):
    # Unleashed bridges clients locally even when the row has no switching flag.
    return dict(locally_switched=True, port_health=None)


# Both CLI joins produce this client/AP format. The role binds the converter
# to each reader without linking one controller plugin to the other.
WIFI_TABLE = 'wifi_client'
WIFI_ERROR = 'device_cli_error'
WIFI_SOURCE = 'query'


def ipv6_gap(alias):
    return {'vantage': alias, 'table': WIFI_TABLE, 'reason': 'address_family_not_supported'}


def wifi_failure(alias, step, status, miss):
    miss(alias, step or WIFI_TABLE, status)


def wifi_candidates(alias, answer, kind, value, vantage, miss, *, management_ip, text):
    for gap in answer.get('missing', ()):
        miss(alias, gap['step'], gap['reason'])
    for row in answer.get('records', ()):
        yield None, [_ruckus_candidate(alias, row, _management_ip=management_ip, _text=text)]


def _ruckus_candidate(alias, row, *, _management_ip, _text):
    ap = row.get('ap') or {}
    return {'controller': alias,
            'client': {key: row.get(key) for key in ('mac', 'ip', 'wlan', 'vlan_id')},
            'ap': {'mac': ap.get('mac'), 'name': _text(ap.get('name')),
                   'management_ip': _management_ip(ap.get('ip')), 'role': _text(ap.get('role')),
                   'uplink_ports': list(ap.get('uplink_ports') or ())},
            'channel': row.get('channel'), 'radio': row.get('radio'), 'joined': bool(ap.get('mac')),
            **({'locally_switched': row['locally_switched']} if 'locally_switched' in row else {})}


def client_reader(engine, serialized, device, limit_reached):
    """The client/AP join of one controller; `serialized` and `device` are the lane and the counted read of this run."""
    @serialized
    @engine._audit_device_call
    def ruckus_read(auth, platform, query, table, parameters):
        """wireless path: one counted, audited Ruckus Unleashed catalogue read, redacted and parsed like ssh_read."""
        from datetime import datetime, timezone
        from .ssh_ruckus import PrivilegedUserActive
        profile, command, _ = engine._ssh_read_state(auth, platform, query, parameters)
        captured = datetime.now(timezone.utc).isoformat(timespec='milliseconds')
        try:
            rc, output = device(auth, profile, command)
        except limit_reached:
            raise
        except PrivilegedUserActive as busy:
            return {'ok': False, 'error_code': busy.code, 'failed_step': query}
        except Exception as exc:
            return {'ok': False, 'error_code': engine._transport_cause(exc) or 'ssh_unavailable', 'failed_step': query}
        cleaned = engine._redact_output(engine._redact_ruckus_read(auth, query, output), auth)
        source = {'query': query, 'command': command, 'content_sha256': engine.digest_text(cleaned), 'captured_at': captured}
        if rc not in (0, None) or engine._cli_refused(profile, cleaned, command=command):
            return {'ok': False, 'error_code': 'device_cli_error', 'failed_step': query, 'sources': [source]}
        parsed = engine._ruckus_parse().summarize_ruckus(query, cleaned)
        if parsed['unparsed_count']:
            return {'ok': False, 'error_code': 'unparsed', 'failed_step': query, 'sources': [source]}
        if parsed.get('incomplete'):
            return {'ok': False, 'error_code': 'incomplete', 'failed_step': query, 'sources': [source]}
        return {'ok': True, 'records': parsed['records'], 'sources': [source]}

    def ruckus(auth, mac, ip):
        """Active clients of one Unleashed controller joined to the AP each is associated to (`show ap all`).

        Both audited reads share one login."""
        with engine._RUCKUS.operation(auth):
            return joined(auth, mac, ip)

    def joined(auth, mac, ip):
        clients = ruckus_read(auth, 'ruckus_unleashed', 'clients', 'wifi_client', None)
        if not clients['ok']:
            return clients
        rows = [row for row in clients['records'] if (mac is not None and row['mac'] == mac) or (ip is not None and row['ip'] == ip)]
        if not rows:
            return {**clients, 'records': []}
        aps = ruckus_read(auth, 'ruckus_unleashed', 'access_points', 'wifi_ap', None)
        if not aps['ok']:
            return {**aps, 'sources': clients['sources'] + aps.get('sources', [])}
        records = []
        for row in rows:
            ap = next((item for item in aps['records'] if item['mac'] and item['mac'] == row['ap_mac']), None)
            records.append({**{key: row[key] for key in ('mac', 'ip', 'wlan', 'vlan_id', 'channel', 'radio')},
                            'ap': None if ap is None else {
                                'mac': ap['mac'], 'name': ap['name'], 'ip': ap['ip'], 'role': ap['role'],
                                'uplink_ports': [port['interface'] for port in ap['lan_ports']
                                                 if (port['logical_link'] or '').lower() == 'up']}})
        return {'ok': True, 'records': records, 'sources': clients['sources'] + aps['sources']}

    return ruckus
